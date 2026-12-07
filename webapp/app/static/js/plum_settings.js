(function () {
  'use strict';
  const calculate = document.querySelector('[data-calculate-stats]');
  if (calculate) {
    const status = document.querySelector('[data-calculate-stats-status]');
    calculate.addEventListener('click', async function () {
      calculate.disabled = true;
      status.textContent = 'Requesting calculation…';
      try {
        const response = await fetch(calculate.dataset.calculateStats, {
          method: 'POST',
          body: new URLSearchParams({csrf_token: calculate.form.elements.csrf_token.value})
        });
        const result = await response.json();
        status.textContent = result.message;
      } catch {
        status.textContent = 'Unable to reach Plum Settings. Reload the page and try again.';
      } finally {
        calculate.disabled = false;
      }
    });
  }
  const activeSection = document.querySelector('[data-active-settings-section]');
  if (activeSection && window.jQuery) {
    window.jQuery('.settings-tabs a[data-toggle="tab"]').on('shown.bs.tab', function () {
      activeSection.value = (this.hash || '').slice(1);
    });
  }

  document.querySelectorAll('[data-prefilled-default]').forEach(function (marker) {
    const input = document.getElementById(marker.dataset.prefilledDefault);
    function markEdited() {
      marker.value = 'false';
    }
    input.addEventListener('input', markEdited);
    input.addEventListener('change', markEdited);
  });
  document.querySelectorAll('[data-secret-field]').forEach(function (field) {
    const action = field.querySelector('[data-secret-action]');
    const input = field.querySelector('[data-secret-value]');
    function update() {
      const replacing = action.value === 'replace';
      input.disabled = !replacing;
      input.required = replacing;
      input.hidden = !replacing;
      if (!replacing) input.value = '';
    }
    action.addEventListener('change', update);
    update();
  });
}());
