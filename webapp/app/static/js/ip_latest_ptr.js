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
                badge.className = 'ip-detail-tag ip-detail-tag-product';
                badge.textContent = value;
                labels.appendChild(badge);
            }
            container.hidden = false;
        })
        .catch(() => {
            container.hidden = true;
        });
})();
