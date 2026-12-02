(function () {
    'use strict';

    const container = document.getElementById('ip-latest-ptr');
    if (!container) return;

    function formatTimestamp(seconds) {
        if (!Number.isFinite(seconds)) return '';
        const date = new Date(seconds * 1000);
        return Number.isNaN(date.getTime()) ? '' :
            `${date.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
    }

    fetch(container.dataset.ptrUrl, {cache: 'no-store'})
        .then(response => {
            if (!response.ok || response.redirected) throw new Error('PTR unavailable');
            return response.json();
        })
        .then(data => {
            if (typeof data.ptr !== 'string' || !data.ptr) return;
            const name = container.querySelector('.ip-latest-ptr-name');
            const labels = container.querySelector('.ip-latest-ptr-labels');
            name.textContent = data.ptr;
            const latestTime = formatTimestamp(data.last_seen);
            if (latestTime) name.title = latestTime;
            for (const value of Array.isArray(data.labels) ? data.labels : []) {
                if (typeof value !== 'string') continue;
                const badge = document.createElement('span');
                badge.className = 'ip-detail-tag ip-ptr-classification';
                const match = /^ptrclassify:([^=]+)="([^"]+)"$/.exec(value);
                const label = match && match[2].replace(/(^|-)([a-z])/g,
                    (_part, separator, letter) => separator + letter.toUpperCase());
                const type = match && match[1].charAt(0).toUpperCase() + match[1].slice(1);
                badge.textContent = match ? `${type}: ${label}` : value;
                badge.title = value;
                labels.appendChild(badge);
            }
            if (Array.isArray(data.records) && data.records.length > 1) {
                const history = document.createElement('details');
                const title = document.createElement('summary');
                title.textContent = `PTR history (${data.records.length})`;
                history.appendChild(title);
                const list = document.createElement('ul');
                for (const record of data.records) {
                    if (typeof record.name !== 'string') continue;
                    const item = document.createElement('li');
                    const time = formatTimestamp(record.last_seen);
                    item.textContent = time ? `${record.name} · ${time}` : record.name;
                    list.appendChild(item);
                }
                history.appendChild(list);
                container.appendChild(history);
            }
            container.hidden = false;
        })
        .catch(() => {
            container.hidden = true;
        });
})();
