// Package api is the machine-facing HTTP API: enrollment and report upload.
package api

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/ingest"
)

// KeyPrefix starts every machine upload key, so a leaked key is easy to recognise in logs and secret scanners.
const KeyPrefix = "cccp_"

// API serves /api/v1.
type API struct {
	Pool            *pgxpool.Pool
	Store           *ingest.Store
	EnrollmentToken string
	MaxUploadBytes  int64
	Log             *slog.Logger
}

// Register adds the API routes to mux.
func (a *API) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/enroll", a.enroll)
	mux.HandleFunc("POST /api/v1/reports", a.upload)
}

type enrollRequest struct {
	MachineID    string `json:"machineId"`
	ComputerName string `json:"computerName"`
	Domain       string `json:"domain"`
	Kind         string `json:"kind"` // host (default) or tenant
}

type enrollResponse struct {
	AssetID int64  `json:"assetId"`
	Key     string `json:"key"`
}

// enroll registers a machine with the shared enrollment token and returns the machine's own upload key.
// Enrolling again (a reinstalled client) returns an additional key; old keys stay valid until revoked.
func (a *API) enroll(w http.ResponseWriter, r *http.Request) {
	if a.EnrollmentToken == "" {
		writeError(w, http.StatusNotFound, "enrollment is turned off on this server (CCCP_ENROLLMENT_TOKEN is not set)")
		return
	}
	tok := bearer(r)
	if subtle.ConstantTimeCompare([]byte(tok), []byte(a.EnrollmentToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid enrollment token")
		return
	}
	var req enrollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	req.MachineID = strings.TrimSpace(req.MachineID)
	req.ComputerName = strings.TrimSpace(req.ComputerName)
	if req.ComputerName == "" {
		writeError(w, http.StatusBadRequest, "computerName is required")
		return
	}
	kind := "host"
	if strings.EqualFold(req.Kind, "tenant") {
		kind = "tenant"
	}
	fqdn := ingest.MakeFQDN(req.ComputerName, req.Domain)

	key, hash, err := NewKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create a key")
		return
	}
	var assetID int64
	err = pgx.BeginFunc(r.Context(), a.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		asset, err := findOrCreateForEnroll(r, q, req.MachineID, fqdn, req.ComputerName, kind)
		if err != nil {
			return err
		}
		assetID = asset.ID
		if _, err := q.CreateHostKey(r.Context(), db.CreateHostKeyParams{AssetID: asset.ID, KeyHash: hash}); err != nil {
			return err
		}
		return q.AddAudit(r.Context(), db.AddAuditParams{
			Actor: "enrollment", Action: "machine.enrolled", Target: fmt.Sprintf("asset:%d", asset.ID),
			Detail: fmt.Sprintf("%s (machine id %q) from %s", fqdn, req.MachineID, clientIP(r)),
		})
	})
	if err != nil {
		a.Log.Error("enroll failed", "err", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	a.Log.Info("machine enrolled", "asset", assetID, "fqdn", fqdn)
	writeJSON(w, http.StatusCreated, enrollResponse{AssetID: assetID, Key: key})
}

func findOrCreateForEnroll(r *http.Request, q *db.Queries, machineID, fqdn, name, kind string) (db.Asset, error) {
	ctx := r.Context()
	if machineID != "" {
		a, err := q.GetAssetByMachineID(ctx, &machineID)
		if err == nil || !errors.Is(err, pgx.ErrNoRows) {
			return a, err
		}
		a, err = q.GetAssetByFQDNWithoutMachineID(ctx, fqdn)
		if err == nil {
			return a, q.SetAssetMachineID(ctx, db.SetAssetMachineIDParams{ID: a.ID, MachineID: &machineID})
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return a, err
		}
		return q.CreateAsset(ctx, db.CreateAssetParams{Kind: kind, MachineID: &machineID, Fqdn: fqdn, DisplayName: name})
	}
	a, err := q.GetAssetByFQDN(ctx, fqdn)
	if err == nil || !errors.Is(err, pgx.ErrNoRows) {
		return a, err
	}
	return q.CreateAsset(ctx, db.CreateAssetParams{Kind: kind, Fqdn: fqdn, DisplayName: name})
}

type uploadResponse struct {
	Kind      ingest.Kind `json:"kind"`
	AssetID   int64       `json:"assetId"`
	ScanID    int64       `json:"scanId,omitempty"`
	SBOMID    int64       `json:"sbomId,omitempty"`
	Duplicate bool        `json:"duplicate"`
	Historic  bool        `json:"historic"`
}

// upload receives one scan report or SBOM, authenticated with the machine's own key.
// The body is the JSON document, optionally gzip-compressed (Content-Encoding: gzip).
func (a *API) upload(w http.ResponseWriter, r *http.Request) {
	q := db.New(a.Pool)
	key := bearer(r)
	if !strings.HasPrefix(key, KeyPrefix) {
		writeError(w, http.StatusUnauthorized, "missing or invalid machine key")
		return
	}
	hk, err := q.GetHostKey(r.Context(), HashKey(key))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusUnauthorized, "unknown or revoked machine key")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	body := http.MaxBytesReader(w, r.Body, a.MaxUploadBytes)
	var reader io.Reader = body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer gz.Close()
		reader = io.LimitReader(gz, a.MaxUploadBytes+1) // the limit applies to the uncompressed size too
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "report is larger than the server allows (CCCP_MAX_UPLOAD_MB)")
		} else {
			writeError(w, http.StatusBadRequest, "could not read body: "+err.Error())
		}
		return
	}
	if int64(len(raw)) > a.MaxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "report is larger than the server allows (CCCP_MAX_UPLOAD_MB)")
		return
	}

	out, err := a.Store.Ingest(r.Context(), raw, ingest.SourceUpload, &hk.AssetID)
	if err != nil {
		switch {
		case errors.Is(err, ingest.ErrMachineMismatch):
			writeError(w, http.StatusForbidden, err.Error())
		case isClientError(err):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			a.Log.Error("upload failed", "asset", hk.AssetID, "err", err)
			writeError(w, http.StatusInternalServerError, "could not store the report")
		}
		return
	}
	_ = q.TouchHostKey(r.Context(), hk.ID)
	a.Log.Info("report received", "asset", out.AssetID, "kind", out.Kind, "duplicate", out.Duplicate, "historic", out.Historic)
	status := http.StatusCreated
	if out.Duplicate {
		status = http.StatusOK
	}
	writeJSON(w, status, uploadResponse{
		Kind: out.Kind, AssetID: out.AssetID, ScanID: out.ScanID, SBOMID: out.SBOMID, Duplicate: out.Duplicate, Historic: out.Historic,
	})
}

// isClientError tells problems with the document (the sender's fault) from server errors.
func isClientError(err error) bool {
	var inv *ingest.InvalidError
	return errors.As(err, &inv)
}

// NewKey returns a new machine key and the hash stored for it.
func NewKey() (key string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	key = KeyPrefix + base64.RawURLEncoding.EncodeToString(b)
	return key, HashKey(key), nil
}

// HashKey is the stored form of a machine key. Keys are random, so a plain SHA-256 is enough.
func HashKey(key string) []byte {
	h := sha256.Sum256([]byte(key))
	return h[:]
}

func bearer(r *http.Request) string {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func clientIP(r *http.Request) string {
	if i := strings.LastIndexByte(r.RemoteAddr, ':'); i > 0 {
		return r.RemoteAddr[:i]
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
