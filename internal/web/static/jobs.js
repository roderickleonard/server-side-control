// Background job viewer: follows a job's output through /jobs/log and shows
// its state. Used by the Maintenance and Migration pages.
(function () {
    'use strict';

    if (window.SSCJobs) return;

    const POLL_MS = 1500;
    const HIDDEN_POLL_MS = 6000;
    const STATE_LABELS = {
        queued: 'Queued',
        running: 'Running',
        succeeded: 'Finished',
        failed: 'Failed',
        cancelled: 'Cancelled',
    };

    function stateClass(state) {
        if (state === 'succeeded') return 'is-ok';
        if (state === 'failed' || state === 'cancelled') return 'is-bad';
        return 'is-idle';
    }

    // attach(panel, id, options) shows job `id` in `panel`, which holds
    // [data-job-log], [data-job-state], [data-job-step] and [data-job-title].
    // options.onFinish(status) runs once when the job ends.
    function attach(panel, id, options) {
        options = options || {};
        if (panel._sscJob) panel._sscJob.stop();
        const log = panel.querySelector('[data-job-log]');
        const stateEl = panel.querySelector('[data-job-state]');
        const stepEl = panel.querySelector('[data-job-step]');
        const titleEl = panel.querySelector('[data-job-title]');
        const cancelBtn = panel.querySelector('[data-job-cancel]');
        let offset = 0;
        let timer = null;
        let stopped = false;
        let finishedReported = false;

        panel.hidden = false;
        if (log) log.textContent = '';
        if (titleEl && options.title) titleEl.textContent = options.title;

        function appendOutput(text) {
            if (!log || !text) return;
            const nearBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 40;
            log.appendChild(document.createTextNode(text));
            if (nearBottom) log.scrollTop = log.scrollHeight;
        }

        function render(status) {
            if (stateEl) {
                stateEl.className = 'job-state pm2-status ' + stateClass(status.state);
                stateEl.textContent = STATE_LABELS[status.state] || status.state;
            }
            if (stepEl) stepEl.textContent = status.step ? '· ' + status.step : '';
            if (cancelBtn) cancelBtn.hidden = !(status.cancellable && (status.state === 'running' || status.state === 'queued'));
        }

        async function poll() {
            timer = null;
            if (stopped || !document.body.contains(panel)) return;
            let delay = document.hidden ? HIDDEN_POLL_MS : POLL_MS;
            try {
                const response = await fetch('/jobs/log?id=' + encodeURIComponent(id) + '&offset=' + offset, {
                    headers: { Accept: 'application/json' },
                    credentials: 'same-origin',
                });
                if (response.redirected) throw new Error('Your session has ended. Sign in again.');
                const payload = await response.json();
                if (!response.ok) throw new Error(payload.error || 'Could not read the job output.');
                if (payload.truncated && offset === 0) appendOutput('… (earlier output omitted)\n');
                appendOutput(payload.output || '');
                offset = payload.next_offset || offset;
                render(payload.status || {});
                const state = payload.status && payload.status.state;
                if (state && state !== 'queued' && state !== 'running') {
                    if (!finishedReported) {
                        finishedReported = true;
                        if (typeof options.onFinish === 'function') options.onFinish(payload.status);
                    }
                    return;
                }
            } catch (error) {
                if (stateEl) {
                    stateEl.className = 'job-state pm2-status is-bad';
                    stateEl.textContent = error.message;
                }
                delay = HIDDEN_POLL_MS;
            }
            if (!stopped) timer = setTimeout(poll, delay);
        }

        if (cancelBtn) {
            cancelBtn.onclick = async () => {
                if (!window.confirm('Stop this job? Steps already done are not undone.')) return;
                cancelBtn.disabled = true;
                try {
                    const response = await fetch('/jobs/cancel', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                        credentials: 'same-origin',
                        body: JSON.stringify({ id }),
                    });
                    const payload = await response.json();
                    if (!response.ok) throw new Error(payload.error || 'Could not stop the job.');
                } catch (error) {
                    if (window.PanelToast) window.PanelToast.show(error.message, 'error');
                } finally {
                    cancelBtn.disabled = false;
                }
            };
        }

        const handle = {
            stop() {
                stopped = true;
                if (timer) clearTimeout(timer);
            },
        };
        panel._sscJob = handle;
        poll();
        return handle;
    }

    window.SSCJobs = { attach };
})();
