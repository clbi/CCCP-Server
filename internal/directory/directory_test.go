package directory

import (
	"strings"
	"testing"
	"time"
)

func TestParseCSV(t *testing.T) {
	in := "\ufeff#TYPE Selected.Microsoft.ActiveDirectory.Management.ADComputer\n" +
		`"Name","DNSHostName","OperatingSystem","Enabled","LastLogonDate","DistinguishedName"` + "\n" +
		`"PC1","pc1.corp.example","Windows 11 Pro","True","2026-11-30 08:15:00","CN=PC1,OU=Clients,DC=corp,DC=example"` + "\n" +
		`"OLD7","","Windows 7 Professional","False","03.02.2024 10:00:00","CN=OLD7,OU=Clients,DC=corp,DC=example"` + "\n" +
		`"","","","","",""` + "\n"
	got, err := ParseCSV(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d computers: %+v", len(got), got)
	}
	if c := got[0]; c.FQDN != "pc1.corp.example" || !c.Enabled || c.LastLogon == nil || c.LastLogon.Day() != 30 || c.OS != "Windows 11 Pro" {
		t.Errorf("PC1: %+v", c)
	}
	if c := got[1]; c.FQDN != "old7.corp.example" || c.Enabled || c.LastLogon == nil || c.LastLogon.Month() != time.February {
		t.Errorf("OLD7: %+v", c)
	}
	if _, err := ParseCSV(strings.NewReader("Foo,Bar\n1,2\n")); err == nil {
		t.Error("a CSV without Name or DNSHostName was accepted")
	}
	if _, err := ParseCSV(strings.NewReader("")); err == nil {
		t.Error("an empty CSV was accepted")
	}
}

func TestFromEntry(t *testing.T) {
	attrs := map[string]string{
		"cn": "SRV1", "dNSHostName": "SRV1.Corp.Example.", "operatingSystem": "Windows Server 2022 Standard",
		"userAccountControl": "4098", // WORKSTATION_TRUST_ACCOUNT | ACCOUNTDISABLE
		"lastLogonTimestamp": "134088768000000000",
		"distinguishedName":  "CN=SRV1,OU=Servers,DC=corp,DC=example",
	}
	c := fromEntry(func(a string) string { return attrs[a] })
	if !c.normalise() || c.FQDN != "srv1.corp.example" || c.Enabled || c.LastLogon == nil || c.LastLogon.Year() != 2025 {
		t.Errorf("entry: %+v %v", c, c.LastLogon)
	}
	if d := domainFromDN("CN=X,OU=Y,DC=Corp,DC=Example"); d != "corp.example" {
		t.Errorf("domainFromDN = %q", d)
	}
	n := Computer{FQDN: "web2.corp.example"}
	if !n.normalise() || n.Name != "WEB2" {
		t.Errorf("name from FQDN: %+v", n)
	}
}
