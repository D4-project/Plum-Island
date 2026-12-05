/* Exercise period selection with the actual module, without backend requests. */
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const window = {
    PlumPortTimeline: {formatDate: String},
    PlumObservationDetails: {load: () => Promise.resolve()},
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname,
    '../webapp/app/static/js/ip_observation_period.js'), 'utf8'), {window, AbortController});
function element() {
    return {
        dataset: {}, style: {}, events: {}, children: [],
        classList: {toggle() {}},
        replaceChildren(...children) { this.children = children; },
        append(...children) { this.children.push(...children); },
        appendChild(child) { this.children.push(child); },
        addEventListener(name, callback) { this.events[name] = callback; },
        querySelectorAll: () => [],
        querySelector: () => null,
        cloneNode: () => element(),
    };
}
function check(observations, expected) {
    const group = element(), summary = element();
    const panes = new Map();
    const entry = {card: {querySelector: () => summary}, items: []};
    observations.forEach(([days, scheme, hidden = false], i) => {
        const pane = element(), fragment = element();
        pane.dataset = {webScheme: scheme, ttl: '55'};
        pane.querySelector = () => fragment;
        panes.set(String(i), pane);
        const tab = element(), link = element();
        tab.style.display = hidden ? 'none' : '';
        link.getAttribute = () => String(i);
        entry.items.push({tab, link, engine: 'nmap', range: {start: days * 86400, end: days * 86400}});
    });
    const doc = {
        getElementById: id => id === 'ip-scan-group' ? group : panes.get(id),
        querySelector: () => null,
        createElement: element,
    };
    const state = window.PlumObservationPeriod.mount(doc, [entry], () => {}, () => {});
    assert.equal(summary.dataset.webScheme || '', expected);
    // Selecting an unidentified single report must not inherit the period link.
    const last = entry.items.at(-1);
    last.link.events.click({preventDefault() {}, stopPropagation() {}});
    assert.equal(summary.hidden, true);
    assert.equal(last.pane.dataset.webScheme, observations.at(-1)[1]);
    // Only the test double lacks DOM layout cleanup.
    group.style.removeProperty = () => {};
    state.destroy();
}
check([[90, 'https'], [100, '']], 'https');
check([[80, 'https'], [90, 'http'], [100, '']], 'http');
check([[80, 'http'], [90, 'https'], [100, '']], 'https');
check([[10, 'https'], [100, '']], ''); // Outside selected 30-day window.
check([[90, 'https', true], [100, '']], ''); // Different hostname.
check([[90, ''], [100, '']], ''); // No web evidence on this port.
console.log('Period links: recent web evidence, scope, protocol changes and single reports OK');
