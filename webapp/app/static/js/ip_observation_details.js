(function (root) {
    'use strict';

    const requests = new WeakMap();
    function load(content) {
        if (!content || content.dataset.state === 'loaded') return;
        if (!requests.has(content)) {
            requests.set(content, fetchDetail(content).finally(() => requests.delete(content)));
        }
        return requests.get(content);
    }

    async function fetchDetail(content) {
        content.dataset.state = 'loading';
        content.textContent = 'Loading observation…';
        try {
            const response = await root.fetch(content.dataset.observationDetails, {cache: 'no-store'});
            if (!response.ok || response.redirected) throw new Error('Unavailable');
            const fragment = new root.DOMParser().parseFromString(await response.text(), 'text/html')
                .querySelector('[data-observation-detail-fragment]');
            if (!fragment) throw new Error('Invalid observation');
            content.replaceChildren(content.ownerDocument.importNode(fragment, true));
            content.dataset.state = 'loaded';
        } catch (_error) {
            delete content.dataset.state;
            content.textContent = 'Unable to load this observation. ';
            const retry = content.ownerDocument.createElement('button');
            retry.type = 'button';
            retry.className = 'btn btn-default btn-sm';
            retry.textContent = 'Retry';
            retry.addEventListener('click', () => load(content));
            content.appendChild(retry);
        }
    }

    function loadActive(scope) {
        scope.querySelectorAll('.ip-port-tab-content > .tab-pane.active [data-observation-details]')
            .forEach(load);
    }

    root.PlumObservationDetails = {load, loadActive};
    if (typeof document === 'undefined') return;
    document.addEventListener('DOMContentLoaded', () => {
        loadActive(document);
        if (root.jQuery) {
            root.jQuery(document).on('shown.bs.tab', '.ip-port-tabs a[data-toggle="tab"]', function () {
                loadActive(this.closest('.ip-port-card'));
            });
        }
    });
})(typeof window === 'undefined' ? globalThis : window);
