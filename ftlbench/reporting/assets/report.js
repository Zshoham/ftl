/* Timeline explorer of the ftlbench run report.
 *
 * Reads the per-trial bins embedded in #timeline-data and draws them into
 * #timeline-explorer. Elements elsewhere on the page carrying data-candidate
 * and data-trial pin the matching trial here. Every recorded string reaches
 * the page through textContent or setAttribute, never innerHTML.
 */
(function () {
  'use strict';

  var SVG = 'http://www.w3.org/2000/svg';
  var WIDTH = 780;
  var HEIGHT = 340;
  var LEFT = 70;
  var RIGHT = 766;
  var TOP = 14;
  var BOTTOM = 296;
  var MINUS = '\u2212';
  // `series` names the per-bin byte array a mode plots; `total` modes plot its running sum.
  var MODES = [
    { key: 'delivered', label: 'Forward total', axis: 'Forward wire bytes received so far', series: 'forward', total: true, so: 'received so far' },
    { key: 'forward', label: 'Forward rate', axis: 'Forward rate at the receiver', series: 'forward' },
    { key: 'goodput-total', label: 'Goodput total', axis: 'First-time payload received so far', series: 'goodput', total: true, so: 'first-time payload so far', missing: 'no recorded goodput' },
    { key: 'goodput', label: 'Goodput rate', axis: 'Goodput at the receiver', series: 'goodput', missing: 'no recorded goodput' },
    { key: 'reverse', label: 'Reverse rate', axis: 'Reverse rate at the sender', series: 'reverse', missing: 'no recorded reverse bytes' }
  ];
  var LISTED_FILES = 3;
  var ALIGNS = [
    { key: 'first', label: 'first frame', axis: 'Seconds from the first frame either end sent' },
    { key: 'bulk', label: 'bulk start', axis: 'Seconds from the bulk start' }
  ];
  var SUBSETS = [
    { key: 'all', label: 'All' },
    { key: 'median', label: 'Median per candidate' }
  ];
  var SMOOTHING = [
    { key: '0', label: 'off' },
    { key: '0.5', label: '0.5 s' },
    { key: '1', label: '1 s' },
    { key: '2', label: '2 s' },
    { key: '10', label: '10 s' }
  ];

  var host = document.getElementById('timeline-explorer');
  var source = document.getElementById('timeline-data');
  var data = null;
  try {
    data = source ? JSON.parse(source.textContent) : null;
  } catch (error) {
    data = null;
  }
  var trials = data && Array.isArray(data.trials) ? data.trials : [];
  if (!host || !trials.length) return;
  var order = Array.isArray(data.candidates) ? data.candidates : [];

  // ---------- helpers ----------
  function isNum(value) {
    return typeof value === 'number' && isFinite(value);
  }
  function node(tag, attrs, parent) {
    var element = document.createElementNS(SVG, tag);
    for (var key in attrs) element.setAttribute(key, attrs[key]);
    if (parent) parent.appendChild(element);
    return element;
  }
  function textNode(x, y, text, attrs, parent) {
    var element = node('text', attrs, parent);
    element.setAttribute('x', x.toFixed(1));
    element.setAttribute('y', y.toFixed(1));
    element.textContent = text;
    return element;
  }
  function tag(name, className, text) {
    var element = document.createElement(name);
    if (className) element.className = className;
    if (text != null) element.textContent = text;
    return element;
  }
  function number(value, decimals) {
    return value.toLocaleString('en-US', {
      minimumFractionDigits: decimals, maximumFractionDigits: decimals
    }).replace('-', MINUS);
  }
  function unitFor(magnitude, rate) {
    var units = [[1e9, 'GB'], [1e6, 'MB'], [1e3, 'kB']];
    for (var i = 0; i < units.length; i++) {
      if (magnitude >= units[i][0]) return { factor: units[i][0], unit: units[i][1] + (rate ? '/s' : '') };
    }
    return { factor: 1, unit: rate ? 'B/s' : 'B' };
  }
  function quantity(value, rate) {
    var scale = unitFor(Math.abs(value), rate);
    var scaled = value / scale.factor;
    return number(scaled, scale.factor === 1 || scaled >= 100 ? 0 : 1) + ' ' + scale.unit;
  }
  function seconds(value) {
    return number(value, Math.abs(value) < 10 ? 2 : 1) + ' s';
  }
  // Ticks stepping by 1, 2, 2.5 or 5 x 10^k, inside [low, high].
  function ticks(low, high, target) {
    var raw = (high - low || 1) / target;
    var magnitude = Math.pow(10, Math.floor(Math.log10(raw)));
    var step = magnitude * 10;
    [1, 2, 2.5, 5].some(function (multiple) {
      if (multiple * magnitude >= raw) { step = multiple * magnitude; return true; }
      return false;
    });
    var values = [];
    for (var value = Math.ceil(low / step - 1e-9) * step; value <= high + step * 1e-9; value += step) {
      values.push(Math.abs(value) < step * 1e-9 ? 0 : value);
    }
    var decimals = 0;
    while (decimals < 3 && Math.abs(step * Math.pow(10, decimals) - Math.round(step * Math.pow(10, decimals))) > 1e-6) decimals++;
    return { values: values, decimals: decimals, step: step };
  }
  function sum(values) {
    return values.reduce(function (total, value) { return total + value; }, 0);
  }

  // ---------- trial preparation ----------
  trials.forEach(function (trial, index) {
    var position = order.indexOf(trial.candidate);
    trial.index = index;
    trial.color = 'var(--series-' + ((position < 0 ? index : position) % 6) + ')';
    trial.label = trial.candidate + ' trial ' + (trial.trial == null ? '?' : trial.trial);
    trial.totals = {};
    ['forward', 'goodput'].forEach(function (series) {
      var running = 0;
      if (Array.isArray(trial[series])) {
        trial.totals[series] = trial[series].map(function (value) { running += value; return running; });
      }
    });
    trial.duration = trial.interval * trial.forward.length;
    trial.end = Math.max(trial.duration, isNum(trial.offsets.last_flow_s) ? trial.offsets.last_flow_s : 0);
  });
  var candidates = order.filter(function (name) {
    return trials.some(function (trial) { return trial.candidate === name; });
  });
  // One median-goodput trial per candidate.
  var medians = {};
  var groups = {};
  trials.forEach(function (trial) {
    if (!trial.ok || !isNum(trial.goodput_Bps)) return;
    var key = trial.candidate;
    (groups[key] = groups[key] || []).push(trial);
  });
  Object.keys(groups).forEach(function (key) {
    var ranked = groups[key].sort(function (a, b) { return a.goodput_Bps - b.goodput_Bps; });
    medians[ranked[(ranked.length - 1) >> 1].index] = true;
  });

  var state = {
    mode: 'delivered', align: 'first', subset: 'all', smooth: '0',
    hidden: {}, pinned: null, hover: null, zoom: null
  };

  function mode() {
    return MODES.filter(function (item) { return item.key === state.mode; })[0];
  }
  function shift(trial) {
    return state.align === 'bulk' ? trial.offsets.bulk_start_s : 0;
  }
  function drawable(trial) {
    if (state.align === 'bulk' && !isNum(trial.offsets.bulk_start_s)) return false;
    return Array.isArray(trial[mode().series]);
  }
  function visible() {
    return trials.filter(function (trial) {
      if (!drawable(trial)) return false;
      if (trial.index === state.pinned) return true;
      if (state.hidden[trial.candidate]) return false;
      return state.subset === 'all' || medians[trial.index];
    });
  }
  function points(trial) {
    var offset = shift(trial);
    var width = trial.interval;
    var result = [];
    if (mode().total) {
      result.push([-offset, 0]);
      trial.totals[mode().series].forEach(function (value, index) { result.push([(index + 1) * width - offset, value]); });
    } else {
      rates(trial).forEach(function (value, index) {
        result.push([index * width - offset, value], [(index + 1) * width - offset, value]);
      });
    }
    return result;
  }
  function valueAt(trial, x) {
    var local = x + shift(trial);
    if (local < 0 || local > trial.duration) return null;
    var width = trial.interval;
    var index = Math.min(Math.floor(local / width), trial.forward.length - 1);
    if (mode().total) {
      var series = mode().series;
      var before = index > 0 ? trial.totals[series][index - 1] : 0;
      return before + (local / width - index) * trial[series][index];
    }
    return rates(trial)[index];
  }
  // Per-bin rate of the plotted series, averaged over the chosen window centred on each bin.
  function rates(trial) {
    var key = state.mode + '/' + state.smooth;
    trial.rates = trial.rates || {};
    if (!trial.rates[key]) {
      var raw = trial[mode().series].map(function (value) {
        return value / trial.interval;
      });
      var half = Math.floor(Number(state.smooth) / trial.interval / 2);
      trial.rates[key] = half < 1 ? raw : raw.map(function (value, index) {
        var span = raw.slice(Math.max(index - half, 0), Math.min(index + half, raw.length - 1) + 1);
        return sum(span) / span.length;
      });
    }
    return trial.rates[key];
  }
  function phaseAt(trial, local) {
    var offsets = trial.offsets;
    var bounds = [['before the first flow frame', offsets.first_flow_s], ['setup', offsets.bulk_start_s],
      ['bulk', offsets.bulk_end_s], ['tail', offsets.last_flow_s]];
    for (var i = 0; i < bounds.length; i++) {
      if (!isNum(bounds[i][1])) return null;
      if (local < bounds[i][1]) return bounds[i][0];
    }
    return 'after the last flow frame';
  }

  // ---------- layout ----------
  while (host.lastChild && host.lastChild.tagName !== 'FIGCAPTION') host.removeChild(host.lastChild);
  var controls = tag('div', 'explorer-controls');
  var plot = tag('div', 'explorer-plot');
  var readout = tag('p', 'explorer-readout');
  readout.setAttribute('aria-live', 'polite');
  host.appendChild(controls);
  host.appendChild(plot);
  host.appendChild(readout);
  var svg = node('svg', {
    viewBox: '0 0 ' + WIDTH + ' ' + HEIGHT, width: WIDTH, height: HEIGHT, role: 'img',
    'aria-label': 'Per-trial timeline; the controls above choose what is drawn'
  }, plot);
  var tip = tag('div', 'explorer-tip');
  tip.hidden = true;
  plot.appendChild(tip);

  function segmented(name, label, options, key) {
    var group = tag('div', 'group');
    group.setAttribute('role', 'radiogroup');
    group.setAttribute('aria-label', label);
    group.appendChild(tag('span', 'name', label));
    var box = tag('span', 'segmented');
    options.forEach(function (option) {
      var item = tag('label');
      var input = tag('input');
      input.type = 'radio';
      input.name = 'explorer-' + name;
      input.value = option.key;
      input.checked = state[key] === option.key;
      input.addEventListener('change', function () {
        state[key] = option.key;
        if (key === 'align') state.zoom = null;
        render();
      });
      item.appendChild(input);
      item.appendChild(document.createTextNode(option.label));
      box.appendChild(item);
    });
    group.appendChild(box);
    controls.appendChild(group);
  }
  segmented('mode', 'Plot', MODES, 'mode');
  segmented('align', 'Time from', ALIGNS, 'align');
  segmented('subset', 'Trials', SUBSETS, 'subset');
  segmented('smooth', 'Smooth rates', SMOOTHING, 'smooth');

  // A checkbox per name; unchecked names are recorded in state[key].
  function toggles(title, names, key, swatch) {
    var inputs = {};
    var group = tag('div', 'group');
    group.appendChild(tag('span', 'name', title));
    names.forEach(function (name) {
      var chip = tag('label', 'chip');
      var input = tag('input');
      input.type = 'checkbox';
      input.checked = true;
      input.addEventListener('change', function () {
        state[key][name] = !input.checked;
        render();
      });
      chip.appendChild(input);
      chip.appendChild(swatch(name));
      chip.appendChild(document.createTextNode(name));
      group.appendChild(chip);
      inputs[name] = input;
    });
    controls.appendChild(group);
    return inputs;
  }
  var chips = candidates.length > 1 ? toggles('Candidates', candidates, 'hidden', function (name) {
    var swatch = tag('span', 'swatch');
    swatch.style.background = trials.filter(function (trial) { return trial.candidate === name; })[0].color;
    return swatch;
  }) : {};

  var pinGroup = tag('label', 'group');
  pinGroup.appendChild(tag('span', 'name', 'Pin'));
  var pinSelect = tag('select');
  pinSelect.appendChild(new Option('no trial', ''));
  trials.forEach(function (trial) {
    var flags = (trial.ok ? '' : ' (failed)') + (trial.outlier ? ' (outlier)' : '');
    pinSelect.appendChild(new Option(trial.label + flags, String(trial.index)));
  });
  pinSelect.addEventListener('change', function () {
    pin(pinSelect.value === '' ? null : Number(pinSelect.value), false);
  });
  pinGroup.appendChild(pinSelect);
  controls.appendChild(pinGroup);

  var reset = tag('button', null, 'Reset zoom');
  reset.type = 'button';
  reset.addEventListener('click', function () { state.zoom = null; render(); });
  controls.appendChild(reset);

  // ---------- drawing ----------
  var view = null;

  function render() {
    while (svg.lastChild) svg.removeChild(svg.lastChild);
    tip.hidden = true;
    reset.disabled = state.zoom === null;
    pinSelect.value = state.pinned === null ? '' : String(state.pinned);
    candidates.forEach(function (name) { if (chips[name]) chips[name].checked = !state.hidden[name]; });
    document.querySelectorAll('.trial-row').forEach(function (row) {
      var trial = lookup(row);
      row.classList.toggle('pinned', !!trial && trial.index === state.pinned);
    });

    var list = visible();
    var rate = !mode().total;
    var low = 0;
    var high = 0;
    list.forEach(function (trial) {
      low = Math.min(low, -shift(trial));
      high = Math.max(high, trial.end - shift(trial));
    });
    var domain = state.zoom || [low, high || 1];
    var peak = 0;
    list.forEach(function (trial) {
      points(trial).forEach(function (point) {
        if (point[0] >= domain[0] && point[0] <= domain[1]) peak = Math.max(peak, point[1]);
      });
      [domain[0], domain[1]].forEach(function (edge) {
        var value = valueAt(trial, edge);
        if (value !== null) peak = Math.max(peak, value);
      });
    });
    var scale = unitFor(peak || 1, rate);
    var peakScaled = (peak || 1) / scale.factor;
    var yTicks = ticks(0, peakScaled, 5);
    var yTop = Math.max(Math.ceil(peakScaled / yTicks.step - 1e-9), 1) * yTicks.step;
    if (yTicks.values[yTicks.values.length - 1] < yTop - yTicks.step * 1e-6) yTicks.values.push(yTop);
    var xTicks = ticks(domain[0], domain[1], 8);

    function x(value) {
      return LEFT + (RIGHT - LEFT) * (value - domain[0]) / (domain[1] - domain[0] || 1);
    }
    function y(value) {
      return BOTTOM - (BOTTOM - TOP) * Math.min(Math.max(value / scale.factor / yTop, 0), 1.02);
    }
    function invert(px) {
      return domain[0] + (px - LEFT) / (RIGHT - LEFT) * (domain[1] - domain[0]);
    }
    view = { x: x, y: y, invert: invert, list: list, rate: rate };

    var clip = node('clipPath', { id: 'explorer-clip' }, node('defs', {}, svg));
    node('rect', { x: LEFT, y: TOP - 4, width: RIGHT - LEFT, height: BOTTOM - TOP + 4 }, clip);

    yTicks.values.forEach(function (value) {
      var py = BOTTOM - (BOTTOM - TOP) * value / yTop;
      node('line', { x1: LEFT, x2: RIGHT, y1: py, y2: py, stroke: 'var(--grid)' }, svg);
      textNode(LEFT - 8, py + 4, number(value, yTicks.decimals), { fill: 'var(--muted)', 'font-size': 11, 'text-anchor': 'end' }, svg);
    });
    xTicks.values.forEach(function (value) {
      var px = x(value);
      node('line', { x1: px, x2: px, y1: TOP, y2: BOTTOM, stroke: 'var(--grid)' }, svg);
      textNode(px, BOTTOM + 16, number(value, xTicks.decimals), { fill: 'var(--muted)', 'font-size': 11, 'text-anchor': 'middle' }, svg);
    });
    node('line', { x1: LEFT, x2: RIGHT, y1: BOTTOM, y2: BOTTOM, stroke: 'var(--muted)' }, svg);
    if (domain[0] < 0 && domain[1] > 0) {
      node('line', { x1: x(0), x2: x(0), y1: TOP, y2: BOTTOM, stroke: 'var(--muted)', 'stroke-dasharray': '3 3' }, svg);
    }
    var axis = ALIGNS.filter(function (item) { return item.key === state.align; })[0].axis;
    textNode((LEFT + RIGHT) / 2, BOTTOM + 36, axis + (state.zoom ? ' (zoomed)' : ''), { fill: 'var(--muted)', 'font-size': 11.5, 'text-anchor': 'middle' }, svg);
    var yLabel = textNode(0, 0, mode().axis + ' (' + scale.unit + ')', { fill: 'var(--muted)', 'font-size': 11.5, 'text-anchor': 'middle' }, svg);
    yLabel.setAttribute('transform', 'translate(16 ' + ((TOP + BOTTOM) / 2) + ') rotate(-90)');

    var layer = node('g', { 'clip-path': 'url(#explorer-clip)' }, svg);
    var pinned = state.pinned === null ? null : trials[state.pinned];
    if (pinned && list.indexOf(pinned) >= 0) drawPhases(layer, pinned, x);

    list.forEach(function (trial) {
      var path = points(trial).map(function (point, index) {
        return (index ? 'L' : 'M') + x(point[0]).toFixed(1) + ',' + y(point[1]).toFixed(1);
      }).join('');
      var style = 'trace' + (trial.ok ? '' : ' failed');
      var line = node('path', { d: path, stroke: trial.color, 'class': style }, layer);
      line.setAttribute('data-index', trial.index);
    });
    if (pinned && list.indexOf(pinned) >= 0) drawDeliveries(layer, pinned, x, y);

    if (!list.length) {
      textNode((LEFT + RIGHT) / 2, (TOP + BOTTOM) / 2, 'No trial matches the current selection.', { fill: 'var(--muted)', 'font-size': 13, 'text-anchor': 'middle', 'font-style': 'italic' }, svg);
    }
    view.cursor = node('line', { y1: TOP, y2: BOTTOM, stroke: 'var(--ink)', 'stroke-width': 0.8, visibility: 'hidden' }, svg);
    view.dot = node('circle', { r: 4, fill: 'var(--paper)', 'stroke-width': 2, visibility: 'hidden' }, svg);
    view.brush = node('rect', { y: TOP, height: BOTTOM - TOP, fill: 'var(--mark)', 'fill-opacity': 0.12, visibility: 'hidden' }, svg);
    view.hit = node('rect', { x: LEFT, y: TOP, width: RIGHT - LEFT, height: BOTTOM - TOP, fill: 'transparent', 'class': 'hit' }, svg);
    focus();
    describe(list);
  }

  function drawPhases(layer, trial, x) {
    var offsets = trial.offsets;
    var offset = shift(trial);
    function band(from, to, fill, label) {
      if (!isNum(from) || !isNum(to)) return;
      var left = x(from - offset);
      var right = x(to - offset);
      node('rect', { x: left, y: TOP, width: Math.max(right - left, 1), height: BOTTOM - TOP, fill: fill, 'fill-opacity': 0.5 }, layer);
      if (right - left > 28) textNode(left + 4, TOP + 12, label, { fill: 'var(--muted)', 'font-size': 10.5 }, layer);
    }
    band(offsets.first_flow_s, offsets.bulk_start_s, 'var(--setup)', 'setup');
    band(offsets.bulk_end_s, offsets.last_flow_s, 'var(--tail)', 'tail');
    var gap = trial.phases.max_idle_gap_s;
    if (isNum(offsets.max_idle_gap_start_s) && isNum(gap) && gap > 0) {
      band(offsets.max_idle_gap_start_s, offsets.max_idle_gap_start_s + gap, 'var(--grid)', 'idle');
    }
    [offsets.bulk_start_s, offsets.bulk_end_s].forEach(function (boundary) {
      if (!isNum(boundary)) return;
      var px = x(boundary - offset);
      node('line', { x1: px, x2: px, y1: TOP, y2: BOTTOM, stroke: 'var(--ink)', 'stroke-width': 0.9, 'stroke-dasharray': '3 3' }, layer);
    });
    var lost = state.mode === 'reverse' ? trial.reverse_lost : trial.forward_lost;
    (lost || []).forEach(function (value, index) {
      if (value <= 0) return;
      var px = x((index + 0.5) * trial.interval - offset);
      node('line', { x1: px, x2: px, y1: BOTTOM - 10, y2: BOTTOM, stroke: 'var(--flag)', 'stroke-width': 1.6 }, layer);
    });
  }

  function deliveredFiles(trial) {
    return trial.deliveries && Array.isArray(trial.deliveries.files) ? trial.deliveries.files : [];
  }
  // Files whose delivery falls in the bin at `local` seconds; late ones count in the last bin.
  function deliveredIn(trial, local) {
    var last = trial.forward.length - 1;
    function bin(seconds) { return Math.min(Math.max(Math.floor(seconds / trial.interval), 0), last); }
    var target = bin(local);
    return deliveredFiles(trial).filter(function (file) { return bin(file[0]) === target; });
  }
  // A dot on the line at each delivery, in total and rate plots alike.
  function drawDeliveries(layer, trial, x, y) {
    var offset = shift(trial);
    deliveredFiles(trial).forEach(function (file) {
      if (!isNum(file[0])) return;
      var value = valueAt(trial, Math.min(Math.max(file[0], 0), trial.duration) - offset);
      if (value === null) return;
      node('circle', { cx: x(file[0] - offset), cy: y(value), r: 3.2, fill: trial.color, stroke: 'var(--paper)', 'stroke-width': 1.2 }, layer);
    });
  }

  function focus() {
    var active = state.hover !== null ? state.hover : state.pinned;
    svg.classList.toggle('focusing', active !== null);
    svg.querySelectorAll('.trace').forEach(function (line) {
      var index = Number(line.getAttribute('data-index'));
      line.classList.toggle('hot', index === state.hover || index === state.pinned);
    });
  }

  function describe(list) {
    while (readout.lastChild) readout.removeChild(readout.lastChild);
    var hidden = trials.filter(function (trial) { return !drawable(trial); }).length;
    var note = hidden ? ' ' + hidden + ' trial' + (hidden > 1 ? 's have' : ' has') + ' '
      + (state.align === 'bulk' ? 'no bulk phase' : mode().missing) + ' and ' + (hidden > 1 ? 'are' : 'is') + ' not drawn.' : '';
    var trial = state.pinned === null ? null : trials[state.pinned];
    if (!trial) {
      readout.appendChild(tag('span', 'muted', list.length + ' of ' + trials.length + ' trials drawn. '
        + 'Hover a line to read it; click it to pin its phases, lost frames and file deliveries.' + note));
      return;
    }
    readout.appendChild(tag('span', 'label', trial.label));
    readout.appendChild(document.createTextNode(' '));
    if (!trial.ok) readout.appendChild(tag('span', 'flag', 'failed'));
    if (trial.outlier) readout.appendChild(tag('span', 'flag', 'goodput outlier'));
    if (!trial.ok || trial.outlier) readout.appendChild(document.createTextNode(' \u00b7 '));
    var phases = trial.phases;
    var parts = [];
    if (isNum(trial.goodput_Bps)) parts.push('goodput ' + quantity(trial.goodput_Bps, true));
    [['setup', phases.setup_s], ['bulk', phases.bulk_s], ['tail', phases.tail_s],
      ['largest idle gap', phases.max_idle_gap_s]].forEach(function (item) {
      if (isNum(item[1])) parts.push(item[0] + ' ' + seconds(item[1]));
    });
    var lost = [['forward', trial.forward_lost], ['reverse', trial.reverse_lost]].map(function (item) {
      return (Array.isArray(item[1]) ? quantity(sum(item[1]), false) : 'not recorded') + ' ' + item[0];
    });
    parts.push('lost ' + lost.join(', '));
    var files = deliveredFiles(trial);
    if (files.length) {
      parts.push(files.length + (files.length > 1 ? ' files' : ' file') + ' delivered, the last '
        + seconds(files[files.length - 1][0]) + ' after the first frame');
    }
    readout.appendChild(document.createTextNode(parts.join(' \u00b7 ') + '.' + note));
    if (list.indexOf(trial) < 0) readout.appendChild(tag('span', 'muted', ' Not drawn in this view.'));
  }

  // ---------- interaction ----------
  function lookup(element) {
    var candidate = element.getAttribute('data-candidate');
    var label = element.getAttribute('data-trial');
    return trials.filter(function (trial) {
      return trial.candidate === candidate && label !== '' && String(trial.trial) === label;
    })[0] || null;
  }

  function pin(index, reveal) {
    state.pinned = index;
    if (index !== null) state.hidden[trials[index].candidate] = false;
    render();
    if (reveal) host.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  function svgX(event) {
    var box = svg.getBoundingClientRect();
    return (event.clientX - box.left) * WIDTH / box.width;
  }
  function svgY(event) {
    var box = svg.getBoundingClientRect();
    return (event.clientY - box.top) * HEIGHT / box.height;
  }

  function nearest(px, py) {
    var best = null;
    var distance = Infinity;
    var time = view.invert(px);
    view.list.forEach(function (trial) {
      var value = valueAt(trial, time);
      if (value === null) return;
      var gap = Math.abs(view.y(value) - py) - (trial.index === state.pinned ? 4 : 0);
      if (gap < distance) { distance = gap; best = { trial: trial, value: value, time: time }; }
    });
    return best;
  }

  function hover(event) {
    var px = svgX(event);
    var py = svgY(event);
    if (px < LEFT || px > RIGHT) return leave();
    var found = nearest(px, py);
    view.cursor.setAttribute('x1', px);
    view.cursor.setAttribute('x2', px);
    view.cursor.setAttribute('visibility', 'visible');
    if (!found) {
      state.hover = null;
      view.dot.setAttribute('visibility', 'hidden');
      tip.hidden = true;
      focus();
      return;
    }
    state.hover = found.trial.index;
    focus();
    view.dot.setAttribute('cx', px);
    view.dot.setAttribute('cy', view.y(found.value));
    view.dot.setAttribute('stroke', found.trial.color);
    view.dot.setAttribute('visibility', 'visible');
    while (tip.lastChild) tip.removeChild(tip.lastChild);
    tip.appendChild(tag('strong', null, found.trial.label));
    var local = found.time + shift(found.trial);
    var phase = phaseAt(found.trial, local);
    tip.appendChild(tag('div', null, seconds(found.time) + (phase ? ' \u00b7 ' + phase : '')));
    tip.appendChild(tag('div', null, quantity(found.value, view.rate) + (view.rate ? '' : ' ' + mode().so)));
    if (found.trial.index === state.pinned) {
      var files = deliveredIn(found.trial, local);
      if (files.length) {
        var names = files.slice(0, LISTED_FILES).map(function (file) {
          return (typeof file[2] === 'string' ? file[2] : 'file') + (isNum(file[1]) ? ' (' + quantity(file[1], false) + ')' : '');
        });
        var more = files.length - names.length;
        tip.appendChild(tag('div', null, 'Delivered ' + names.join(', ') + (more ? ' + ' + more + ' more' : '')));
      }
    }
    tip.hidden = false;
    var box = plot.getBoundingClientRect();
    var left = event.clientX - box.left + plot.scrollLeft + 14;
    if (left + tip.offsetWidth > plot.scrollLeft + box.width) left -= tip.offsetWidth + 28;
    tip.style.left = left + 'px';
    tip.style.top = Math.max(event.clientY - box.top - tip.offsetHeight - 10, 0) + 'px';
  }

  function leave() {
    state.hover = null;
    tip.hidden = true;
    if (view) {
      view.cursor.setAttribute('visibility', 'hidden');
      view.dot.setAttribute('visibility', 'hidden');
    }
    focus();
  }

  var drag = null;
  svg.addEventListener('pointerdown', function (event) {
    if (event.button !== 0 || svgX(event) < LEFT || svgX(event) > RIGHT) return;
    drag = { start: Math.max(svgX(event), LEFT), moved: false };
    svg.setPointerCapture(event.pointerId);
  });
  svg.addEventListener('pointermove', function (event) {
    if (!drag) return hover(event);
    var px = Math.min(Math.max(svgX(event), LEFT), RIGHT);
    if (Math.abs(px - drag.start) > 6) drag.moved = true;
    if (!drag.moved) return;
    leave();
    view.brush.setAttribute('x', Math.min(px, drag.start));
    view.brush.setAttribute('width', Math.abs(px - drag.start));
    view.brush.setAttribute('visibility', 'visible');
  });
  svg.addEventListener('pointerup', function (event) {
    if (!drag) return;
    var start = drag.start;
    var moved = drag.moved;
    drag = null;
    if (moved) {
      var end = Math.min(Math.max(svgX(event), LEFT), RIGHT);
      var bounds = [view.invert(Math.min(start, end)), view.invert(Math.max(start, end))];
      if (bounds[1] - bounds[0] > 1e-3) state.zoom = bounds;
      render();
      return;
    }
    var found = nearest(svgX(event), svgY(event));
    var close = found && Math.abs(view.y(found.value) - svgY(event)) < 14;
    pin(close && found.trial.index !== state.pinned ? found.trial.index : null, false);
  });
  svg.addEventListener('pointercancel', function () { drag = null; render(); });
  svg.addEventListener('pointerleave', function () { if (!drag) leave(); });
  svg.addEventListener('dblclick', function () { state.zoom = null; render(); });
  host.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && state.pinned !== null) pin(null, false);
  });

  document.querySelectorAll('.trial-row, .trial-mark').forEach(function (element) {
    var trial = lookup(element);
    if (!trial) return;
    var row = element.classList.contains('trial-row');
    element.setAttribute('tabindex', '0');
    element.setAttribute('role', 'button');
    element.setAttribute('aria-label', 'Pin ' + trial.label + ' in the timeline explorer');
    element.addEventListener('click', function () { pin(trial.index, !row); });
    element.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        pin(trial.index, !row);
      }
    });
    if (row) {
      element.addEventListener('mouseenter', function () { state.hover = trial.index; focus(); });
      element.addEventListener('mouseleave', function () { state.hover = null; focus(); });
    }
  });

  render();
})();

/* Page conveniences independent of the explorer: the contents list marks the
 * section being read, links into a collapsed appendix open it, and the
 * reproduction command gets a copy button when the clipboard is available.
 */
(function () {
  'use strict';

  function reveal(id) {
    var element = id ? document.getElementById(id) : null;
    for (var node = element; node; node = node.parentElement) {
      if (node.tagName === 'DETAILS') node.open = true;
    }
  }
  document.addEventListener('click', function (event) {
    var link = event.target.closest ? event.target.closest('a[href^="#"]') : null;
    if (link) reveal(decodeURIComponent(link.getAttribute('href').slice(1)));
  });
  window.addEventListener('hashchange', function () { reveal(decodeURIComponent(location.hash.slice(1))); });
  reveal(decodeURIComponent(location.hash.slice(1)));

  var links = Array.prototype.slice.call(document.querySelectorAll('.toc a[href^="#"]'));
  var queued = false;
  function spy() {
    queued = false;
    var line = window.innerHeight * 0.3;
    var bottom = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
    var current = null;
    links.forEach(function (link) {
      var element = document.getElementById(link.getAttribute('href').slice(1));
      if (!element) return;
      // An appendix body sits inside its <details>; the summary marks where it starts.
      var top = (element.closest('details') || element).getBoundingClientRect().top;
      if (top <= line || (bottom && top < window.innerHeight)) current = link;
    });
    links.forEach(function (link) {
      link.classList.toggle('current', link === current);
      if (link === current) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
  }
  function queue() {
    if (queued) return;
    queued = true;
    window.requestAnimationFrame(spy);
  }
  if (links.length) {
    window.addEventListener('scroll', queue, { passive: true });
    window.addEventListener('resize', queue);
    document.addEventListener('toggle', queue, true);
    spy();
  }

  if (!navigator.clipboard) return;
  document.querySelectorAll('.copyable').forEach(function (box) {
    var pre = box.querySelector('pre');
    if (!pre) return;
    var button = document.createElement('button');
    var reset = null;
    button.type = 'button';
    button.className = 'copy';
    button.textContent = 'Copy';
    button.addEventListener('click', function () {
      function show(text) {
        button.textContent = text;
        clearTimeout(reset);
        reset = setTimeout(function () { button.textContent = 'Copy'; }, 1600);
      }
      navigator.clipboard.writeText(pre.textContent).then(
        function () { show('Copied'); },
        function () { show('Copy failed'); }
      );
    });
    box.appendChild(button);
  });
})();
