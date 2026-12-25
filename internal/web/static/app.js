// Theme switch and chart tooltips. Pages work without this file; every chart also has its numbers in the page.
(function () {
  "use strict";
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem("theme");
    if (saved === "light" || saved === "dark") root.dataset.theme = saved; // before the first paint
  } catch (e) { /* storage is blocked: follow the system */ }

  function isDark() {
    return root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  }

  var tip, cross;

  function showTip(x, y, fill) {
    if (!tip) {
      tip = document.createElement("div");
      tip.className = "tip";
      tip.setAttribute("role", "status");
      document.body.appendChild(tip);
    }
    tip.textContent = "";
    fill(tip);
    tip.hidden = false;
    var w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.max(4, x + 14 + w > innerWidth ? x - w - 14 : x + 14) + "px";
    tip.style.top = Math.max(4, Math.min(innerHeight - h - 4, y - h / 2)) + "px";
  }

  function hide() {
    if (tip) tip.hidden = true;
    if (cross) { cross.remove(); cross = null; }
  }

  // showDay puts the crosshair on day i of a trend chart and lists that day's values.
  function showDay(svg, data, i, clientY) {
    if (cross) cross.remove();
    cross = document.createElementNS("http://www.w3.org/2000/svg", "line");
    cross.setAttribute("class", "cross");
    cross.setAttribute("x1", data.x[i]);
    cross.setAttribute("x2", data.x[i]);
    cross.setAttribute("y1", svg.dataset.top);
    cross.setAttribute("y2", svg.dataset.bottom);
    svg.appendChild(cross);
    svg.chartDay = i;
    var box = svg.getBoundingClientRect();
    var x = box.left + data.x[i] * box.width / svg.viewBox.baseVal.width;
    showTip(x, clientY === undefined ? box.top + box.height / 2 : clientY, function (el) {
      var head = document.createElement("b");
      head.textContent = data.d[i];
      el.appendChild(head);
      data.s.forEach(function (s) {
        if (s.v[i] === null) return;
        var row = document.createElement("div"), key = document.createElement("i");
        key.className = s.c;
        row.append(key, s.n + ": " + s.v[i]);
        el.appendChild(row);
      });
    });
  }

  function chartData(svg) {
    if (!svg.chartData) svg.chartData = JSON.parse(svg.dataset.chart);
    return svg.chartData;
  }

  document.addEventListener("pointermove", function (e) {
    if (!(e.target instanceof Element)) return;
    var mark = e.target.closest("[data-tip]");
    if (mark) {
      if (cross) hide();
      showTip(e.clientX, e.clientY, function (el) { el.textContent = mark.dataset.tip; });
      return;
    }
    var svg = e.target.closest("svg[data-chart]");
    if (!svg) { hide(); return; }
    var data = chartData(svg), box = svg.getBoundingClientRect();
    var x = (e.clientX - box.left) * svg.viewBox.baseVal.width / box.width, best = 0;
    data.x.forEach(function (v, i) { if (Math.abs(v - x) < Math.abs(data.x[best] - x)) best = i; });
    showDay(svg, data, best, e.clientY);
  });
  document.addEventListener("pointerleave", hide);
  document.addEventListener("scroll", hide, true);

  // Keyboard: focus a trend chart and use the arrow keys; focus a square to read it.
  document.addEventListener("focusin", function (e) {
    var el = e.target;
    if (!el.matches(":focus-visible")) return;
    if (el.matches("svg[data-chart]")) {
      showDay(el, chartData(el), chartData(el).x.length - 1);
    } else if (el.matches("[data-tip]")) {
      var box = el.getBoundingClientRect();
      showTip(box.right, box.top, function (t) { t.textContent = el.dataset.tip; });
    }
  });
  document.addEventListener("focusout", hide);
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") { hide(); return; }
    var svg = e.target;
    if (!(svg instanceof Element) || !svg.matches("svg[data-chart]") || (e.key !== "ArrowLeft" && e.key !== "ArrowRight")) return;
    e.preventDefault();
    var data = chartData(svg), last = data.x.length - 1;
    var from = svg.chartDay === undefined ? last : svg.chartDay;
    showDay(svg, data, Math.max(0, Math.min(last, from + (e.key === "ArrowLeft" ? -1 : 1))));
  });

  document.addEventListener("DOMContentLoaded", function () {
    var button = document.querySelector("[data-theme-toggle]");
    if (!button) return;
    function label() { button.textContent = isDark() ? "Light theme" : "Dark theme"; }
    button.hidden = false;
    label();
    button.addEventListener("click", function () {
      root.dataset.theme = isDark() ? "light" : "dark";
      try { localStorage.setItem("theme", root.dataset.theme); } catch (e) { /* only for this page then */ }
      label();
    });
  });
})();
