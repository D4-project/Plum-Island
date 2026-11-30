'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const script = fs.readFileSync(path.join(__dirname, '../webapp/app/static/js/ip_latest_ptr.js'), 'utf8');

async function render(data) {
    const name = {textContent: ''};
    const labels = {children: [], appendChild(node) { this.children.push(node); }};
    const container = {
        hidden: true,
        dataset: {ptrUrl: '/plum/ip/8.8.8.8/ptr'},
        querySelector(selector) { return selector === '.ip-latest-ptr-name' ? name : labels; }
    };
    const context = {
        document: {
            getElementById: () => container,
            createElement: () => ({textContent: '', className: ''})
        },
        fetch: async () => ({ok: true, redirected: false, json: async () => data})
    };
    vm.runInNewContext(script, context);
    await new Promise(resolve => setImmediate(resolve));
    return {container, name, labels};
}

(async () => {
    const result = await render({
        ptr: '<img src=x onerror=alert(1)>',
        labels: ['ptrclassify:allocation="dynamic"', 'ptrclassify:naming="generic-reverse"']
    });
    assert.equal(result.container.hidden, false);
    assert.equal(result.name.textContent, '<img src=x onerror=alert(1)>');
    assert.deepEqual(result.labels.children.map(item => item.textContent),
        ['Allocation: Dynamic', 'Naming: Generic-Reverse']);
    assert.equal(result.labels.children[1].title, 'ptrclassify:naming="generic-reverse"');
    assert(result.labels.children.every(item => item.className.includes('ip-ptr-classification')));
    const empty = await render({ptr: null, labels: []});
    assert.equal(empty.container.hidden, true);
    console.log('PTR header and labels are rendered as text');
})().catch(error => { console.error(error); process.exitCode = 1; });
