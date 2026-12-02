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
        children: [],
        appendChild(node) { this.children.push(node); },
        querySelector(selector) { return selector === '.ip-latest-ptr-name' ? name : labels; }
    };
    const context = {
        document: {
            getElementById: () => container,
            createElement: tag => ({
                tag, textContent: '', className: '', children: [],
                appendChild(node) { this.children.push(node); }
            })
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
    const history = await render({
        ptr: 'mail.example.org', last_seen: 100, labels: [],
        records: [{name: 'mail.example.org', last_seen: 100}, {name: 'old.example.org', last_seen: 10}]
    });
    assert.equal(history.name.title, '1970-01-01 00:01:40 UTC');
    const [details] = history.container.children;
    assert.equal(details.tag, 'details');
    assert.equal(details.children[0].textContent, 'PTR history (2)');
    assert.equal(details.children[1].children[1].textContent, 'old.example.org · 1970-01-01 00:00:10 UTC');
    const empty = await render({ptr: null, labels: []});
    assert.equal(empty.container.hidden, true);

    for (const dir of ['', 'themes/plum']) {
        const template = fs.readFileSync(
            path.join(__dirname, '../webapp/app/templates', dir, 'search_kvrocks.html'),
            'utf8'
        );
        const start = template.indexOf('function renderIpRequestedHostnames(');
        const end = template.indexOf('function updateIpTimestamps(', start);
        assert(start >= 0 && end > start);
        const badges = [];
        const target = {
            replaceChildren() { badges.length = 0; },
            appendChild(badge) { badges.push(badge); }
        };
        const context = {
            document: {querySelector: () => target, createElement: () => ({})},
            CSS: {escape: value => value},
            window: {fitSearchBadgeRow() {}},
            updateSearchIpTagsVisibility() {}
        };
        vm.runInNewContext(template.slice(start, end), context);
        context.renderIpRequestedHostnames(
            '8.8.8.8', ['app.example.org', 'mail.example.org'], ['mail.example.org']
        );
        assert.deepEqual(badges.map(badge => badge.textContent), ['mail.example.org', 'app.example.org']);
        assert.match(badges[0].className, /search-ip-ptr-hostname/);
        assert.match(badges[1].className, /search-ip-requested-hostname/);
    }
    console.log('PTR header and first search badge are rendered as text');
})().catch(error => { console.error(error); process.exitCode = 1; });
