/* One observation window shared by the port histories of the selected hostname. */
(function (root) {
    'use strict';
    const DAY = 86400;
    const savedSelections = new WeakMap();

    function copyTags(target, badges) {
        const unique = new Map();
        badges.forEach(badge => unique.set(badge.textContent.trim(), badge));
        const names = [...unique.keys()].sort((a, b) => a.localeCompare(b));
        target.replaceChildren(...names.map(name => unique.get(name).cloneNode(true)));
        target.hidden = !names.length;
    }

    function mergeDetails(target, items, retry) {
        const blocks = new Map();
        let incomplete = false;
        for (const item of items) { // Most recent first, including ties in the port's tab order.
            const fragment = item.pane.querySelector('[data-observation-detail-fragment]');
            if (!fragment) {
                incomplete = true;
                continue;
            }
            for (const block of fragment.querySelectorAll('[data-period-block]')) {
                const key = block.dataset.periodBlock;
                if (blocks.has(key)) continue;
                const copy = block.cloneNode(true);
                const date = target.ownerDocument.createElement('small');
                date.className = 'ip-period-source-date';
                date.textContent = root.PlumPortTimeline.formatDate(item.range.end) + ' UTC';
                copy.querySelector('.ip-hosts-title, .ip-script-title')?.append(' ', date);
                blocks.set(key, copy);
            }
        }
        target.replaceChildren(...blocks.values());
        if (incomplete) {
            const button = target.ownerDocument.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-default btn-xs';
            button.textContent = 'Retry missing observation details';
            button.addEventListener('click', retry);
            target.appendChild(button);
        } else if (!blocks.size && items.length) {
            // All selected reports are empty. Show the single-report message once.
            const empty = items[0].pane.querySelector('[data-observation-detail-fragment]');
            target.appendChild(empty.cloneNode(true));
        }
    }

    function mount(doc, cards, updatePortSiteLink, sync) {
        const group = doc.getElementById('ip-scan-group');
        const saved = savedSelections.get(group);
        const label = doc.querySelector('[data-period-label]');
        const summaryTags = doc.querySelector('#ip-scan-summary .ip-detail-tags');
        const listeners = new AbortController();
        const listenerOptions = {signal: listeners.signal};
        const overlays = new Map();
        let revision = 0;
        let latest = -Infinity;
        let single = null;
        let activeTrack = null;
        let scrollRemainder = 0;

        // Collapsing results above a port changes its document position. Keep the
        // track under the pointer, even when older results finish loading later.
        function keepTrackPosition(change) {
            const before = activeTrack?.getBoundingClientRect();
            change();
            if (!before || before.bottom <= 0 || before.top >= root.innerHeight) return;

            const page = doc.scrollingElement;
            // scrollBy rounds to physical pixels. Carry that fraction between
            // detail loads so a long list of ports cannot drift by several pixels.
            const top = before.top + scrollRemainder;
            const offset = () => activeTrack.getBoundingClientRect().top - top;
            const previousPadding = parseFloat(group.style.paddingBottom) || 0;
            const targetScroll = page.scrollTop + offset();
            const space = Math.ceil(targetScroll + page.clientHeight - (page.scrollHeight - previousPadding));
            const padding = Math.max(0, space);
            if (padding !== previousPadding) group.style.paddingBottom = padding ? padding + 'px' : '';
            const delta = offset();
            if (delta) root.scrollBy({top: delta, behavior: 'instant'});
            scrollRemainder = Math.max(-0.5, Math.min(0.5, -offset()));
        }

        for (const entry of cards) {
            entry.summary = entry.card.querySelector('.ip-port-period');
            for (const item of entry.items) {
                item.pane = doc.getElementById(item.link.getAttribute('aria-controls'));
                if (item.range && item.tab.style.display !== 'none') latest = Math.max(latest, item.range.end);
                if (item.tab === saved?.tab) single = item;
                item.link.addEventListener('click', event => {
                    event.preventDefault();
                    event.stopPropagation();
                    activeTrack = entry.host;
                    single = item;
                    apply();
                }, listenerOptions);
            }
        }
        const initialStart = Number.isFinite(latest) ? latest - 30 * DAY : null;
        const period = saved?.period || {start: initialStart, end: latest};

        function showBounds() {
            overlays.forEach(update => update());
            if (!label) return;
            const fmt = root.PlumPortTimeline.formatDate;
            if (single) label.textContent = 'Single scan · ' + fmt(single.range?.end) + ' UTC';
            else label.textContent = initialStart === null ? '' : fmt(period.start) + ' – ' + fmt(period.end) + ' UTC';
        }

        function renderSummary(entry, items, badges) {
            const {summary} = entry;
            summary.replaceChildren();
            summary.hidden = Boolean(single) || initialStart === null;
            if (summary.hidden) return;
            if (!items.length) {
                delete summary.dataset.webScheme;
                const message = doc.createElement('div');
                message.className = 'text-muted';
                message.textContent = 'No observations during this timeframe.';
                summary.appendChild(message);
                return;
            }
            const newest = items[0].pane;
            const engines = new Set(items.map(item => item.engine));
            // Items already belong to this port/hostname/window, newest first.
            // An unidentified newer scan must not hide earlier web evidence.
            const webObservation = items.find(item =>
                ['http', 'https'].includes(item.pane.dataset.webScheme));
            summary.dataset.webScheme = webObservation?.pane.dataset.webScheme || '';
            const meta = doc.createElement('div');
            meta.className = 'ip-port-observation-meta';
            const values = doc.createElement('span');
            values.textContent = 'TTL ' + newest.dataset.ttl + ' · Engine ' +
                (engines.size > 1 ? 'multiple' : items[0].engine);
            const tags = doc.createElement('span');
            tags.className = 'ip-port-observation-tags';
            copyTags(tags, badges);
            meta.append(values, tags);
            const details = doc.createElement('div');
            summary.append(meta, details);
            return details;
        }

        function apply() {
            keepTrackPosition(renderSelection);
        }

        function renderSelection() {
            const generation = ++revision;
            const jobs = [];
            const allBadges = [];
            for (const entry of cards) {
                const items = entry.items.filter(item => {
                    const active = item === single;
                    item.tab.classList.toggle('active', active);
                    item.pane.classList.toggle('active', active);
                    return single ? active : item.tab.style.display !== 'none' && item.range &&
                        item.range.start <= period.end && item.range.end >= period.start;
                }).reverse(); // Server sorts by (last seen, UID) ascending.
                const badges = items.flatMap(item => Array.from(item.pane.querySelectorAll('.ip-port-observation-tags .ip-detail-tag')));
                for (const badge of badges) allBadges.push(badge);
                const details = renderSummary(entry, items, badges);
                updatePortSiteLink(entry.card);
                if (!details) continue;
                const missing = items.filter(item => !item.pane.querySelector('[data-observation-detail-fragment]'));
                if (!missing.length) {
                    mergeDetails(details, items, apply);
                    continue;
                }
                details.textContent = 'Loading scan details…';
                let remaining = missing.length;
                for (const item of missing) {
                    jobs.push(async () => {
                        await root.PlumObservationDetails.load(item.pane.querySelector('[data-observation-details]'));
                        if (--remaining === 0 && generation === revision) {
                            keepTrackPosition(() => mergeDetails(details, items, apply));
                        }
                    });
                }
            }
            if (summaryTags) copyTags(summaryTags, allBadges);
            if (single) root.PlumObservationDetails.load(single.pane.querySelector('[data-observation-details]'));
            sync();
            showBounds();
            // Reuse loaded fragments and stop picking up work when the user changes selection.
            const queue = jobs.values();
            async function worker() {
                for (const job of queue) {
                    if (generation !== revision) return;
                    await job();
                }
            }
            for (let i = 0; i < Math.min(4, jobs.length); i++) worker();
        }
        function restorePeriod(track) {
            if (!single) return;
            activeTrack = track;
            single = null;
            apply();
        }

        function paint(entry, svg, domain, width, height, node) {
            if (initialStart === null || width <= 28) return;
            const span = domain.max - domain.min;
            const scale = (width - 28) / span;
            const project = t => 14 + (Math.max(domain.min, Math.min(domain.max, t)) - domain.min) * scale;
            const band = node('rect', {height, y: 0, class: 'ip-period-band', 'pointer-events': 'none'});
            band.addEventListener('click', () => restorePeriod(entry.host));
            band.addEventListener('keydown', event => {
                if (!single || !['Enter', ' '].includes(event.key)) return;
                event.preventDefault();
                restorePeriod(entry.host);
            });
            svg.appendChild(band);
            const handles = {};
            for (const edge of ['start', 'end']) {
                const handle = node('rect', {width: 10, height, y: 0, class: 'ip-period-handle',
                    role: 'slider', tabindex: 0, 'aria-label': edge === 'start' ? 'Period start (UTC)' : 'Period end (UTC)'});
                svg.appendChild(handle);
                handles[edge] = handle;
                function move(t) {
                    const min = edge === 'end' ? Math.max(period.start, domain.min) : domain.min;
                    const max = edge === 'start' ? Math.min(period.end, domain.max) : domain.max;
                    period[edge] = Math.round(Math.max(min, Math.min(max, t)));
                    showBounds();
                }
                let down = null;
                handle.addEventListener('pointerdown', event => {
                    if (single || event.button !== 0 || down) return;
                    event.preventDefault();
                    activeTrack = entry.host;
                    down = {id: event.pointerId, value: period[edge], x: event.clientX};
                    handle.setPointerCapture(event.pointerId);
                });
                handle.addEventListener('pointermove', event => {
                    if (down?.id === event.pointerId) move(down.value + (event.clientX - down.x) / scale);
                });
                handle.addEventListener('pointerup', event => {
                    if (down?.id !== event.pointerId) return;
                    move(down.value + (event.clientX - down.x) / scale);
                    down = null;
                    apply();
                });
                handle.addEventListener('lostpointercapture', () => {
                    if (!down) return;
                    period[edge] = down.value;
                    down = null;
                    showBounds();
                });
                handle.addEventListener('keydown', event => {
                    if (single || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
                    event.preventDefault();
                    activeTrack = entry.host;
                    const step = event.shiftKey ? 7 * DAY : Math.min(DAY, Math.max(1, Math.round(span / 100)));
                    if (event.key === 'Home') move(domain.min);
                    else if (event.key === 'End') move(domain.max);
                    else move(period[edge] + (event.key === 'ArrowLeft' ? -step : step));
                    apply();
                });
            }
            function update() {
                const left = project(period.start), right = project(period.end);
                // A collapsed period still needs a clickable band in single-scan mode.
                const bandWidth = Math.max(single ? 8 : 0, right - left);
                band.setAttribute('x', (left + right - bandWidth) / 2);
                band.setAttribute('width', bandWidth);
                if (single) {
                    band.setAttribute('role', 'button');
                    band.setAttribute('tabindex', '0');
                    band.setAttribute('aria-label', 'Restore selected period');
                } else {
                    band.removeAttribute('role');
                    band.removeAttribute('tabindex');
                    band.removeAttribute('aria-label');
                }
                band.classList.toggle('ip-period-inactive', Boolean(single));
                for (const [edge, handle] of Object.entries(handles)) {
                    const value = period[edge];
                    handle.style.display = single || value < domain.min || value > domain.max ? 'none' : '';
                    handle.setAttribute('x', edge === 'start' ? left - 10 : right);
                    handle.setAttribute('aria-valuemin', edge === 'start' ? domain.min : Math.max(domain.min, period.start));
                    handle.setAttribute('aria-valuemax', edge === 'end' ? domain.max : Math.min(domain.max, period.end));
                    handle.setAttribute('aria-valuenow', value);
                    handle.setAttribute('aria-valuetext', root.PlumPortTimeline.formatDate(value) + ' UTC');
                }
            }
            overlays.set(entry, update);
            update();
        }

        apply();
        return {initialStart, paint, destroy() {
            ++revision;
            if (group) savedSelections.set(group, {tab: single?.tab, period});
            if (group) group.style.removeProperty('padding-bottom');
            listeners.abort();
            overlays.clear();
        }};
    }
    root.PlumObservationPeriod = {mount};
})(window);
