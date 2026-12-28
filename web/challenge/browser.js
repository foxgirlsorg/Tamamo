/*
 * Tamamo browser check: the page's half. Plain ES2017, no dependencies.
 *
 * TamamoBrowser.collect(task, workerURL, done) lays out the box the server
 * described, measures it, notes a few facts about the browser and calls
 * done(report). The server decides what they mean (internal/core/browser.go).
 * It reads no canvas, fonts, plugins or anything else that would identify a
 * visitor, and the server doesn't store the report.
 */
(function (root) {
  'use strict';

  // box creates an element that ignores the page's own and custom CSS.
  function box(parent, css) {
    var e = document.createElement('div');
    e.style.setProperty('all', 'initial', 'important');
    css.display = css.display || 'block';
    css['box-sizing'] = css['box-sizing'] || 'border-box';
    Object.keys(css).forEach(function (k) { e.style.setProperty(k, css[k], 'important'); });
    parent.appendChild(e);
    return e;
  }

  // measure must match LayoutTask.Answer on the server.
  function measure(t) {
    var host = box(document.documentElement, {
      position: 'absolute', top: '0', left: '-3000px', width: '2000px', height: '10px',
      overflow: 'hidden', visibility: 'hidden', 'pointer-events': 'none', direction: 'ltr'
    });
    host.setAttribute('aria-hidden', 'true');
    try {
      var row = box(host, {
        display: 'flex', position: 'relative', width: t.width + 'px', height: '20px', direction: 'ltr',
        'padding-left': t.padding + 'px', 'padding-right': t.padding + 'px'
      });
      var cols = t.grow.map(function (g, i) {
        // A margin, not column-gap: older browsers have no gap in flex rows.
        return box(row, {
          'margin-left': (i ? t.gap : 0) + 'px', 'flex-grow': String(g), 'flex-shrink': '1', 'flex-basis': '0px', 'min-width': '0', height: '10px' });
      });
      var wrap = box(host, { display: 'flex', 'flex-wrap': 'wrap', width: t.wrap + 'px', direction: 'ltr' });
      for (var i = 0; i < t.tiles; i++) box(wrap, { flex: 'none', width: t.tile_w + 'px', height: t.tile_h + 'px' });
      // Not offsetWidth: it rounds to screen pixels, which depends on the zoom.
      var rect = function (e) { return e.getBoundingClientRect(); };
      var out = cols.map(function (c) { return rect(c).width; });
      out.push(rect(cols[cols.length - 1]).left - rect(row).left, rect(wrap).height);
      return out;
    } finally {
      host.parentNode.removeChild(host);
    }
  }

  // probe asks a worker what it sees: scripts that disguise a browser often
  // only patch the page. done(null) when workers are blocked or silent.
  function probe(url, done) {
    var w = null, over = false;
    function finish(r) {
      if (over) return;
      over = true;
      if (w) { try { w.terminate(); } catch (e) { /* ignore */ } }
      done(r);
    }
    setTimeout(function () { finish(null); }, 3000);
    try {
      w = new Worker(url);
      w.onmessage = function (ev) { finish(ev.data && ev.data.type === 'probe' ? ev.data : null); };
      w.onerror = function (ev) { if (ev && ev.preventDefault) ev.preventDefault(); finish(null); };
      w.postMessage({ probe: true });
    } catch (e) { finish(null); }
  }

  function collect(task, workerURL, done) {
    var nav = navigator, layout = [];
    try { layout = measure(task); } catch (e) { /* an empty answer fails the check */ }
    probe(workerURL, function (p) {
      done({
        layout: layout,
        user_agent: String(nav.userAgent || ''),
        language: String(nav.language || ''),
        webdriver: nav.webdriver === true || !!(p && p.webdriver),
        patched: Object.getOwnPropertyNames(nav).length > 0,
        no_window: !(root.outerWidth > 0 && root.outerHeight > 0),
        worker: p ? { user_agent: p.user_agent, language: p.language } : null
      });
    });
  }

  root.TamamoBrowser = { collect: collect, measure: measure };
})(window);
