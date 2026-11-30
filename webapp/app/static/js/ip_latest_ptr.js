(function () {
    'use strict';

    const container = document.getElementById('ip-latest-ptr');
    if (!container) return;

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
            container.hidden = false;
        })
        .catch(() => {
            container.hidden = true;
        });
})();
