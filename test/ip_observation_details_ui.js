const assert = require('assert');
const vm = require('vm');
const fs = require('fs');
const code = fs.readFileSync('webapp/app/static/js/ip_observation_details.js', 'utf8');

(async () => {
    const events = {};
    const calls = [];
    let fail = false;
    let tabHandler;
    const ownerDocument = {
        importNode: node => node,
        createElement: () => ({
            addEventListener: (_event, callback) => { ownerDocument.retry = callback; }
        })
    };
    function placeholder(url) {
        return {
            dataset: {observationDetails: url},
            ownerDocument,
            textContent: '',
            appendChild(button) { this.button = button; },
            replaceChildren(value) { this.rendered = value; }
        };
    }
    const current = placeholder('/latest');
    const older = placeholder('/older');
    let active = [current];
    const document = {
        addEventListener: (name, callback) => { events[name] = callback; },
        querySelectorAll: () => active
    };
    const window = {
        fetch: async url => {
            calls.push(url);
            if (fail) throw Error('offline');
            return {ok: true, redirected: false, text: async () => 'html'};
        },
        DOMParser: class {
            parseFromString() {
                return {querySelector: () => ({label: 'rendered'})};
            }
        },
        jQuery: () => ({on: (_event, _selector, callback) => { tabHandler = callback; }})
    };
    vm.runInNewContext(code, {window, document});
    events.DOMContentLoaded();
    await new Promise(resolve => setImmediate(resolve));
    assert.deepStrictEqual(calls, ['/latest']);
    assert.equal(current.dataset.state, 'loaded');
    active = [older];
    tabHandler.call({closest: () => document});
    await new Promise(resolve => setImmediate(resolve));
    assert.deepStrictEqual(calls, ['/latest', '/older']);
    window.PlumObservationDetails.loadActive(document);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(calls.length, 2);
    const next = placeholder('/hostname-latest');
    active = [next];
    fail = true;
    window.PlumObservationDetails.loadActive(document);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(next.dataset.state, undefined);
    assert.equal(next.button.textContent, 'Retry');
    fail = false;
    ownerDocument.retry();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(next.dataset.state, 'loaded');
    console.log('Latest, selected history, cached revisit, hostname swap and retry passed');
})().catch(error => { console.error(error); process.exit(1); });
