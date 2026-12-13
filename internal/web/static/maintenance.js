// Maintenance page: loads /maintenance/status, renders updates, kernel and
// reboot readiness, and starts update / reboot actions.
(function () {
    'use strict';

    const root = document.querySelector('[data-maintenance]');
    if (!root || root._sscMounted) return;
    root._sscMounted = true;

    const isAdmin = root.dataset.admin === '1';
    const statusURL = root.dataset.statusEndpoint;
    const actionURL = root.dataset.actionEndpoint;
    const jobPanel = root.querySelector('[data-m-job-panel]');
    let status = null;
    let filter = 'security';

    const $ = (name) => root.querySelector('[data-m="' + name + '"]');

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function toast(message, type) {
        if (window.PanelToast) window.PanelToast.show(message, type || 'success');
    }

    function relative(unix) {
        if (!unix) return 'never';
        const seconds = Math.max(0, Math.round(Date.now() / 1000 - unix));
        if (seconds < 90) return 'just now';
        const minutes = Math.round(seconds / 60);
        if (minutes < 90) return minutes + ' min ago';
        const hours = Math.round(minutes / 60);
        if (hours < 36) return hours + ' h ago';
        return Math.round(hours / 24) + ' days ago';
    }

    function dateTime(unix) {
        return new Date(unix * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
    }

    function setText(name, text) {
        const node = $(name);
        if (node) node.textContent = text;
    }

    async function postAction(body) {
        const response = await fetch(actionURL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify(body),
        });
        if (response.redirected) throw new Error('Your session has ended. Sign in again.');
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.error || 'The action failed.');
        return payload;
    }

    async function load(fresh) {
        try {
            const response = await fetch(statusURL + (fresh ? '?fresh=1' : ''), {
                headers: { Accept: 'application/json' },
                credentials: 'same-origin',
            });
            if (response.redirected) throw new Error('Your session has ended. Sign in again.');
            const payload = await response.json();
            if (!response.ok) throw new Error(payload.error || 'Status could not be loaded.');
            status = payload;
            render();
        } catch (error) {
            setText('os', error.message);
        }
    }

    function render() {
        const s = status;
        const packages = s.packages || [];
        setText('os', s.os || 'Unknown system');
        setText('kernel', s.running_kernel || '–');
        setText('lists-age', relative(s.lists_updated_at));

        setText('security-count', String(s.security_count || 0));
        setText('cve-count', s.cve_count ? s.cve_count + ' CVEs' : '');
        setText('security-note', s.security_count ? 'Fixes known vulnerabilities' : 'Nothing to patch');
        setText('all-count', String(packages.length));
        setText('all-note', packages.length ? packages.filter((p) => p.kernel).length + ' kernel packages' : 'System is up to date');
        setText('mysql-note', s.mysql_restart ? 'MySQL restarts' : '');

        setText('kernel-state', s.kernel_pending ? 'Reboot to load' : 'Current');
        setText('kernel-note', s.kernel_pending && s.latest_kernel ? s.running_kernel + ' → ' + s.latest_kernel : (s.running_kernel || ''));
        setText('livepatch', s.livepatch ? 'Livepatch: ' + s.livepatch : '');

        const auto = s.auto_updates || {};
        setText('auto-state', !auto.installed ? 'Not installed' : (auto.enabled ? 'On' : 'Off'));
        setText('auto-last', auto.last_run ? 'last run ' + auto.last_run.slice(0, 16) : '');
        setText('auto-note', auto.blacklist && auto.blacklist.length ? 'Skips: ' + auto.blacklist.join(', ') : 'Security updates install daily');

        renderBanners();
        renderPackages();
        renderPM2();
        renderServices();
        renderReboot();
        root.querySelectorAll('[data-m-needs-updates]').forEach((button) => {
            const wanted = button.getAttribute('data-fill-mode') === 'security' ? s.security_count : packages.length;
            button.disabled = !isAdmin || !wanted;
        });
    }

    function renderBanners() {
        const box = $('banners');
        box.textContent = '';
        const s = status;
        if (s.reboot_required || s.kernel_pending) {
            const reasons = (s.reboot_packages || []).join(', ');
            box.appendChild(el('div', 'alert alert-warn', 'A reboot is needed to finish installed updates' + (reasons ? ' (' + reasons + ')' : '') + '.'));
        }
        if (s.scheduled_reboot) {
            box.appendChild(el('div', 'alert alert-info', 'Reboot scheduled for ' + dateTime(s.scheduled_reboot.at) + '.'));
        }
        if ((s.reboot_risks || []).length) {
            const names = s.reboot_risks.map((r) => r.user).join(', ');
            box.appendChild(el('div', 'alert', 'PM2 apps of ' + names + ' will not start again after a reboot. Fix them in "PM2 after reboot" first.'));
        }
        (s.notes || []).forEach((note) => box.appendChild(el('div', 'alert alert-info', note)));
    }

    function renderPackages() {
        const body = $('packages');
        body.textContent = '';
        const rows = (status.packages || []).filter((p) => filter === 'all' || p.security);
        if (!rows.length) {
            const tr = el('tr');
            const td = el('td', 'muted-cell', filter === 'security' ? 'No security updates waiting.' : 'Everything is up to date.');
            td.colSpan = 3;
            tr.appendChild(td);
            body.appendChild(tr);
            return;
        }
        rows.forEach((pkg) => {
            const tr = el('tr');
            const name = el('td');
            name.appendChild(el('span', 'row-title', pkg.name));
            const tags = el('span', 'row-sub');
            if (pkg.security) tags.appendChild(el('span', 'tag tag-danger', 'security'));
            if (pkg.kernel) tags.appendChild(el('span', 'tag tag-php', 'kernel'));
            if (pkg.urgency && pkg.urgency !== 'medium' && pkg.urgency !== 'low') tags.appendChild(el('span', 'tag tag-static', pkg.urgency));
            if (tags.childNodes.length) name.appendChild(tags);
            tr.appendChild(name);

            const version = el('td', 'mono');
            version.appendChild(el('span', 'row-sub', pkg.installed));
            version.appendChild(el('span', '', '→ ' + pkg.candidate));
            tr.appendChild(version);

            const fixes = el('td', 'maint-cves');
            const cves = pkg.cves || [];
            cves.slice(0, 3).forEach((cve) => {
                const link = el('a', 'cve-link mono', cve);
                link.href = 'https://ubuntu.com/security/' + encodeURIComponent(cve);
                link.target = '_blank';
                link.rel = 'noopener noreferrer';
                fixes.appendChild(link);
            });
            if (cves.length > 3) fixes.appendChild(el('span', 'muted-cell', '+' + (cves.length - 3) + ' more'));
            if (!cves.length) fixes.appendChild(el('span', 'muted-cell', pkg.security ? 'see changelog' : '–'));
            tr.appendChild(fixes);
            body.appendChild(tr);
        });
    }

    function renderPM2() {
        const body = $('pm2');
        body.textContent = '';
        const users = status.pm2 || [];
        if (!users.length) {
            const tr = el('tr');
            const td = el('td', 'muted-cell', 'No PM2 users on this server.');
            td.colSpan = 4;
            tr.appendChild(td);
            body.appendChild(tr);
            return;
        }
        users.forEach((entry) => {
            const safe = entry.online === 0 || (entry.startup_enabled && entry.saved && !(entry.unsaved || []).length);
            const tr = el('tr');
            const user = el('td');
            user.appendChild(el('span', 'row-title', entry.user));
            if ((entry.unsaved || []).length) user.appendChild(el('span', 'row-sub', 'Not saved: ' + entry.unsaved.join(', ')));
            tr.appendChild(user);
            tr.appendChild(el('td', 'num', String(entry.online)));
            let text = 'Starts on boot';
            if (entry.online === 0) text = 'Nothing running';
            else if (!entry.startup_enabled) text = 'No startup service';
            else if (!entry.saved) text = 'List not saved';
            else if ((entry.unsaved || []).length) text = 'List out of date';
            tr.appendChild(el('td')).appendChild(el('span', 'pm2-status ' + (safe ? 'is-ok' : 'is-bad'), text));
            const actions = el('td', 'actions-col');
            if (!safe && isAdmin) {
                const button = el('button', 'btn-cta btn-sm', 'Fix');
                button.type = 'button';
                button.title = 'Install the pm2-' + entry.user + ' startup service and save the running apps';
                button.addEventListener('click', async () => {
                    button.disabled = true;
                    try {
                        const result = await postAction({ action: 'pm2_startup', user: entry.user });
                        toast(result.message);
                        await load(true);
                    } catch (error) {
                        toast(error.message, 'error');
                        button.disabled = false;
                    }
                });
                actions.appendChild(button);
            }
            tr.appendChild(actions);
            body.appendChild(tr);
        });
    }

    function renderServices() {
        const panel = $('services-panel');
        const list = $('services');
        const services = status.services_needing_restart || [];
        list.textContent = '';
        services.forEach((service) => list.appendChild(el('li', 'mono', service)));
        panel.hidden = !services.length;
    }

    function renderReboot() {
        const s = status;
        const pill = $('reboot-pill');
        pill.textContent = '';
        let copy = 'No reboot needed.';
        let pillText = 'Not needed';
        let pillClass = 'is-ok';
        if (s.scheduled_reboot) {
            copy = 'Scheduled for ' + dateTime(s.scheduled_reboot.at) + '.';
            pillText = 'Scheduled';
            pillClass = 'is-idle';
        } else if (s.reboot_required || s.kernel_pending) {
            copy = 'Needed to load ' + (s.kernel_pending ? 'the new kernel ' + (s.latest_kernel || '') : 'updated system libraries') + '. Sites are offline for one to three minutes.';
            pillText = 'Needed';
            pillClass = 'is-bad';
        }
        if (s.microcode_pending) copy += ' CPU microcode is also waiting.';
        pill.appendChild(el('span', 'pm2-status ' + pillClass, pillText));
        setText('reboot-copy', copy);
        root.querySelectorAll('[data-m-scheduled-only]').forEach((button) => {
            button.hidden = !s.scheduled_reboot;
        });
    }

    // ── Jobs ──
    function followJob(id, title) {
        if (!window.SSCJobs || !jobPanel) return;
        window.SSCJobs.attach(jobPanel, id, {
            title,
            onFinish(job) {
                toast(job.state === 'succeeded' ? 'Job finished.' : 'Job ' + job.state + (job.error ? ': ' + job.error : '') + '.', job.state === 'succeeded' ? 'success' : 'error');
                load(true);
            },
        });
        jobPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    root.addEventListener('click', async (event) => {
        const opener = event.target.closest('[data-job-open]');
        if (opener) {
            followJob(opener.getAttribute('data-job-open'), opener.getAttribute('data-job-name'));
            return;
        }
        const tab = event.target.closest('[data-m-filter] button');
        if (tab) {
            filter = tab.dataset.value;
            tab.parentElement.querySelectorAll('button').forEach((b) => b.classList.toggle('is-active', b === tab));
            if (status) renderPackages();
            return;
        }
        const actionButton = event.target.closest('[data-m-action]');
        if (!actionButton) return;
        const action = actionButton.getAttribute('data-m-action');
        actionButton.disabled = true;
        try {
            if (action === 'refresh_lists') {
                setText('lists-age', 'refreshing…');
                await postAction({ action: 'refresh_lists' });
                toast('Package lists refreshed.');
                await load(true);
            } else if (action === 'cancel_reboot') {
                const result = await postAction({ action: 'reboot', mode: 'cancel' });
                toast(result.message);
                await load(true);
            }
        } catch (error) {
            toast(error.message, 'error');
            if (status) render();
        } finally {
            actionButton.disabled = !isAdmin;
        }
    });

    // ── Update dialog ──
    const updateDialog = document.getElementById('maint-update-dialog');
    const updateForm = updateDialog && updateDialog.querySelector('[data-m-update-form]');

    function selectedUpdates() {
        const mode = updateForm.querySelector('[name="mode"]').value;
        const skip = Array.from(updateForm.querySelectorAll('[name="exclude"]:checked')).map((input) => input.value);
        return (status.packages || []).filter((p) => (mode === 'all' || p.security) && !skip.some((prefix) => p.name.indexOf(prefix) === 0));
    }

    // refreshUpdateSummary recounts after an exclusion checkbox changes, so
    // the summary and warnings describe what will really be installed.
    function refreshUpdateSummary() {
        const mode = updateForm.querySelector('[name="mode"]').value;
        const packages = selectedUpdates();
        const cves = new Set();
        packages.forEach((p) => (p.cves || []).forEach((cve) => cves.add(cve)));
        updateDialog.querySelector('[data-m-update-summary]').textContent = packages.length
            ? packages.length + ' package' + (packages.length === 1 ? '' : 's') + ' will be upgraded' +
              (mode === 'security' && cves.size ? ', fixing ' + cves.size + ' known CVEs' : '') + '.'
            : 'Nothing left to install with these exclusions.';

        const warnings = updateDialog.querySelector('[data-m-update-warnings]');
        warnings.textContent = '';
        if (packages.some((p) => p.name.indexOf('mysql-server') === 0)) {
            warnings.appendChild(el('li', '', 'MySQL restarts during the upgrade; sites lose database access for a few seconds.'));
        }
        if (packages.some((p) => p.kernel)) {
            warnings.appendChild(el('li', '', 'A new kernel is installed. It is used after the next reboot.'));
        }
        updateForm.querySelector('[type="submit"]').disabled = !packages.length;
    }

    function prepareUpdateDialog() {
        if (!status || !updateForm) return;
        const mode = updateForm.querySelector('[name="mode"]').value;
        const packages = (status.packages || []).filter((p) => mode === 'all' || p.security);
        updateDialog.querySelector('[data-m-update-title]').textContent = mode === 'all' ? 'Update everything' : 'Install security updates';

        const excludeBox = updateDialog.querySelector('[data-m-update-exclude]');
        excludeBox.textContent = '';
        const blacklist = (status.auto_updates && status.auto_updates.blacklist) || [];
        blacklist.forEach((prefix) => {
            const affected = packages.filter((p) => p.name.indexOf(prefix) === 0);
            if (!affected.length) return;
            const label = el('label', 'checkbox-row compact');
            const input = el('input');
            input.type = 'checkbox';
            input.name = 'exclude';
            input.value = prefix;
            input.checked = true;
            input.addEventListener('change', refreshUpdateSummary);
            label.appendChild(input);
            label.appendChild(el('span', '', 'Skip ' + prefix + '* (' + affected.length + ' packages) — automatic updates on this server skip them too'));
            excludeBox.appendChild(label);
        });
        refreshUpdateSummary();
    }

    root.addEventListener('click', (event) => {
        if (event.target.closest('[data-dialog-open="maint-update-dialog"]')) setTimeout(prepareUpdateDialog, 0);
        if (event.target.closest('[data-dialog-open="maint-reboot-dialog"]')) setTimeout(prepareRebootDialog, 0);
    });

    if (updateForm) {
        updateForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const mode = updateForm.querySelector('[name="mode"]').value;
            const exclude = Array.from(updateForm.querySelectorAll('[name="exclude"]:checked')).map((input) => input.value);
            const submit = updateForm.querySelector('[type="submit"]');
            submit.disabled = true;
            try {
                const result = await postAction({ action: 'apply_updates', mode, exclude });
                updateDialog.close();
                toast(result.message);
                if (result.job) followJob(result.job.id, result.job.title);
            } catch (error) {
                toast(error.message, 'error');
            } finally {
                submit.disabled = false;
            }
        });
    }

    // ── Reboot dialog ──
    const rebootDialog = document.getElementById('maint-reboot-dialog');
    const rebootForm = rebootDialog && rebootDialog.querySelector('[data-m-reboot-form]');

    function prepareRebootDialog() {
        if (!rebootForm) return;
        const mode = rebootForm.querySelector('[name="mode"]').value;
        rebootDialog.querySelector('[data-m-reboot-when-soon]').hidden = mode !== 'soon';
        rebootDialog.querySelector('[data-m-reboot-when-at]').hidden = mode !== 'at';
        const riskBox = rebootDialog.querySelector('[data-m-reboot-risks]');
        riskBox.textContent = '';
        const risks = (status && status.reboot_risks) || [];
        if (!risks.length) return;
        const alert = el('div', 'alert');
        const text = el('span', '', 'These PM2 apps will stay down after the reboot: ');
        text.appendChild(el('strong', '', risks.map((r) => r.user + ' (' + r.online + ' online)').join(', ')));
        alert.appendChild(text);
        riskBox.appendChild(alert);
        const label = el('label', 'checkbox-row compact');
        const input = el('input');
        input.type = 'checkbox';
        input.name = 'accept_risks';
        input.required = true;
        label.appendChild(input);
        label.appendChild(el('span', '', 'Reboot anyway; I will start them by hand.'));
        riskBox.appendChild(label);
    }

    if (rebootForm) {
        rebootForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const mode = rebootForm.querySelector('[name="mode"]').value;
            const at = rebootForm.querySelector('[name="at"]').value;
            const accept = !!(rebootForm.querySelector('[name="accept_risks"]') || {}).checked;
            const submit = rebootForm.querySelector('[type="submit"]');
            submit.disabled = true;
            try {
                const result = await postAction({ action: 'reboot', mode, at, accept_risks: accept });
                rebootDialog.close();
                toast(result.message);
                await load(true);
            } catch (error) {
                toast(error.message, 'error');
            } finally {
                submit.disabled = false;
            }
        });
    }

    root.querySelectorAll('[data-unix]').forEach((cell) => {
        const unix = Number(cell.getAttribute('data-unix'));
        if (unix) cell.textContent = dateTime(unix);
    });

    if (root.dataset.activeJob) followJob(root.dataset.activeJob);
    load(false);
})();
