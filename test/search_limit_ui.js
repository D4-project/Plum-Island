'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {templatePath} = require('./ui_template_paths');

const template = fs.readFileSync(templatePath('search_kvrocks.html'), 'utf8');
const start = template.indexOf('async function runSearchPage(');
const source = template.slice(start, template.indexOf('\n}', start) + 2);

async function check(cap, expectedPages) {
    const calls = [];
    const elements = new Map();
    const noop = () => {};
    let shown = 0;
    let loadMore = false;
    const context = {
        AbortController, performance, SEARCH_PAGE_SIZE: 100,
        document: {getElementById(id) {
            if (!elements.has(id)) elements.set(id, {value: 'port:443'});
            return elements.get(id);
        }},
        setLoadMoreLoading: noop, resetSearchDebug: noop, resetTagLookups: noop,
        setDownloadButtonState: noop, setSearchLoading: noop, abortActiveSearch: noop,
        getSearchTimeRange: () => ({}), getInclusiveDayCount: () => 1,
        formatProcessingTime: () => '1 ms', recordSearchDebug: noop,
        requestAnimationFrame: callback => callback(), readJsonResponse: async data => data,
        buildSearchParams: (_query, _range, _cursor, _id, limit) => limit,
        renderSearchChunk: data => Array(data.pagination.returned),
        renderLoadMoreButton: () => { loadMore = true; },
        isSearchNavigationAbort: () => false,
        setAlertMessage: (_el, error) => { throw Error(error); },
        fetch: async url => {
            const limit = Number(url.split('?')[1]);
            calls.push(limit);
            shown += limit;
            return {status: true, search_id: 'session', pagination: {
                returned: limit, shown, result_limit: cap, next_cursor: 900,
                has_more: cap === null || shown < cap,
            }};
        },
    };
    vm.createContext(context);
    await vm.runInContext(source + '\nrunSearchPage(null, false)', context);
    assert.deepEqual(calls, expectedPages);
    assert.equal(loadMore, cap === null);
    if (cap) assert.match(elements.get('info').textContent, /limit reached/i);
}

(async () => {
    await check(225, [100, 100, 25]);
    await check(null, [100]);
    console.log('Search Scans result limit and default pagination OK');
})().catch(error => { console.error(error); process.exitCode = 1; });
