// Migration page: shows what moves, checks the new server and starts the
// background migration job.
(function () {
    'use strict';

    const root = document.querySelector('[data-migration]');
    if (!root || root._sscMounted) return;
    root._sscMounted = true;
    if (root.dataset.admin !== '1') return;

    const actionURL = root.dataset.actionEndpoint;
    const jobPanel = root.querySelector('[data-g-job-panel]');
    const $ = (name) => root.querySelector('[data-g="' + name + '"]');
    let lastTarget = null;
    // nginx site files that stay on this server; sent with the check and the start.
    const keepFiles = new Set();
    let lastKeep = [];

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function toast(message, type) {
        if (window.PanelToast) window.PanelToast.show(message, type || 'success');
    }

    function bytes(value) {
        if (!value) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let index = 0;
        while (value >= 1024 && index < units.length - 1) {
            value /= 1024;
            index++;
        }
        return (value >= 100 || index === 0 ? Math.round(value) : value.toFixed(1)) + ' ' + units[index];
    }

    function plural(count, word) {
        return count + ' ' + word + (count === 1 ? '' : 's');
    }

    async function request(url, options) {
        const response = await fetch(url, Object.assign({ credentials: 'same-origin', headers: { Accept: 'application/json' } }, options || {}));
        if (response.redirected) throw new Error('Your session has ended. Sign in again.');
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.error || 'The request failed.');
        return payload;
    }

    function postAction(body) {
        return request(actionURL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify(body),
        });
    }

    // ── Step 1 and 2: inventory, requirements, key ──
    function renderInventory(data) {
        const inv = data.inventory || {};
        const box = $('inventory');
        box.textContent = '';
        const dbBytes = (inv.databases || []).reduce((sum, db) => sum + (db.bytes || 0), 0);
        const facts = [
            ['Sites', plural((inv.domains || []).length, 'domain')],
            ['Linux accounts', String((inv.users || []).length)],
            ['Databases', (inv.databases || []).length + ' · ' + bytes(dbBytes)],
            ['Database users', String(inv.db_users || 0)],
            ['PM2 users', String((inv.pm2_users || []).length)],
            ['Data on disk', bytes(inv.used_bytes)],
        ];
        const grid = el('dl', 'migr-facts');
        facts.forEach(([label, value]) => {
            const item = el('div');
            item.appendChild(el('dt', '', label));
            item.appendChild(el('dd', '', value));
            grid.appendChild(item);
        });
        box.appendChild(grid);
        box.appendChild(el('p', 'muted maint-copy', 'Also copied: nginx, TLS certificates, PHP, Redis, Supervisor, cron jobs, firewall rules and the panel itself (' + (inv.os_name || 'this OS') + ', ' + (inv.arch || '') + ').'));
        if ((inv.services || []).length) {
            box.appendChild(el('p', 'muted maint-copy', 'Running services: ' + inv.services.join(', ') + '.'));
        }
        if ((inv.unmanaged || []).length) {
            const warn = el('div', 'alert alert-warn');
            const text = el('span');
            text.appendChild(document.createTextNode('Not moved, the panel does not manage them: '));
            text.appendChild(el('strong', '', inv.unmanaged.join(', ')));
            text.appendChild(document.createTextNode('. Files in home folders are copied, but these services are not installed or started.'));
            warn.appendChild(text);
            box.appendChild(warn);
        }

        renderSites(box, inv.sites || []);

        const req = $('requirements');
        req.textContent = '';
        (data.requirements || []).forEach((line) => req.appendChild(el('li', '', line)));

        const key = (data.key && data.key.public_key) || '';
        $('key-command').textContent = key
            ? "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '" + key + "' >> ~/.ssh/authorized_keys"
            : 'The panel could not create its migration key.';
    }

    // A site whose backend the panel does not move (a service of its own)
    // would fail the check on the new server; keeping it here avoids that.
    function renderSites(box, sites) {
        if (!sites.length) return;
        const wrap = el('details', 'migr-sites');
        const summary = el('summary', '', 'Sites that stay on this server');
        const count = el('span', 'muted', '');
        summary.appendChild(count);
        wrap.appendChild(summary);
        wrap.appendChild(el('p', 'muted maint-copy', 'Tick a site whose app the panel does not move, such as a service of its own. Its files are still copied, but the new server does not serve it, it is not checked there and its DNS stays here.'));
        const list = el('ul', 'migr-site-list');
        const updateCount = () => {
            count.textContent = keepFiles.size ? ' · ' + keepFiles.size + ' kept' : '';
        };
        sites.forEach((site) => {
            const item = el('li');
            const label = el('label', 'checkbox-row compact');
            const input = el('input');
            input.type = 'checkbox';
            input.checked = keepFiles.has(site.file);
            input.addEventListener('change', () => {
                if (input.checked) keepFiles.add(site.file); else keepFiles.delete(site.file);
                updateCount();
                // An earlier check no longer matches the choice.
                if (!$('result-panel').hidden) {
                    $('result-panel').hidden = true;
                    toast('Check the new server again to see the new plan.', 'info');
                }
            });
            label.appendChild(input);
            const text = el('span', 'migr-site');
            const names = site.names || [];
            text.appendChild(el('strong', '', names[0] || site.file));
            if (names.length > 1) text.appendChild(el('span', 'muted', ' +' + (names.length - 1)));
            const meta = [site.file.replace(/^\/etc\/nginx\//, '')];
            if ((site.upstreams || []).length) meta.push('→ ' + site.upstreams.join(', '));
            text.appendChild(el('small', 'mono muted', meta.join(' ')));
            text.title = names.join(', ');
            label.appendChild(text);
            item.appendChild(label);
            list.appendChild(item);
        });
        wrap.appendChild(list);
        updateCount();
        box.appendChild(wrap);
    }

    async function loadInventory(fresh) {
        try {
            renderInventory(await request(root.dataset.inventoryEndpoint + (fresh ? '?fresh=1' : '')));
        } catch (error) {
            $('inventory').textContent = error.message;
        }
    }

    root.addEventListener('click', async (event) => {
        const copy = event.target.closest('[data-g-copy]');
        if (copy) {
            const text = $(copy.getAttribute('data-g-copy')).textContent;
            try {
                await navigator.clipboard.writeText(text);
                toast('Copied.');
            } catch (error) {
                toast('Copy failed; select the text instead.', 'error');
            }
            return;
        }
        const opener = event.target.closest('[data-job-open]');
        if (opener) {
            followJob(opener.getAttribute('data-job-open'), opener.getAttribute('data-job-name'));
            return;
        }
        const dns = event.target.closest('[data-g-dns]');
        if (dns) {
            const rollback = dns.hasAttribute('data-g-rollback');
            const question = rollback
                ? 'Point the Route 53 records of this migration back to this server?'
                : 'Point the Route 53 records of this migration to the new server?';
            if (!window.confirm(question)) return;
            dns.disabled = true;
            try {
                const result = await postAction({ action: 'dns', job_id: dns.getAttribute('data-g-dns'), rollback });
                toast(result.message);
            } catch (error) {
                toast(error.message, 'error');
            } finally {
                dns.disabled = false;
            }
        }
    });

    // ── Step 3: check the new server ──
    const statusIcons = { ok: 'bi-check-circle-fill', warn: 'bi-exclamation-triangle-fill', fail: 'bi-x-circle-fill' };

    function renderPreflight(preflight) {
        const panel = $('result-panel');
        panel.hidden = false;
        const facts = preflight.target_facts || {};
        $('target-name').textContent = (facts.hostname || preflight.target.host) + ' · ' + (facts.os_name || '') + ' · ' + (facts.cpus || '?') + ' cores · ' + bytes((facts.memory_mb || 0) * 1048576) + ' RAM';

        const checks = $('checks');
        checks.textContent = '';
        (preflight.checks || []).forEach((check) => {
            const item = el('li', 'migr-check is-' + check.status);
            const icon = el('i', 'bi ' + (statusIcons[check.status] || 'bi-circle'));
            item.appendChild(icon);
            const text = el('div');
            text.appendChild(el('strong', '', check.label));
            text.appendChild(el('span', '', check.detail));
            item.appendChild(text);
            checks.appendChild(item);
        });

        const plan = preflight.dns || [];
        const table = $('dns-table');
        const body = $('dns');
        body.textContent = '';
        plan.forEach((item) => {
            const tr = el('tr');
            tr.appendChild(el('td', 'mono', item.name.replace(/\.$/, '').replace('\\052', '*')));
            tr.appendChild(el('td', 'mono', item.values.join(', ')));
            tr.appendChild(el('td', 'mono', item.new_values.join(', ')));
            tr.appendChild(el('td', 'num', String(item.ttl)));
            body.appendChild(tr);
        });
        table.hidden = !plan.length;
        let note = plan.length
            ? plan.length + ' Route 53 records point here. Their TTL is lowered to 60 s when the migration starts; they switch after every site answers on the new server.'
            : 'No Route 53 record points at this server.';
        if (preflight.dns_error) note = preflight.dns_error + '.';
        $('dns-note').textContent = note;
        const manual = $('dns-manual');
        manual.textContent = '';
        (preflight.dns_manual || []).forEach((line) => manual.appendChild(el('li', '', line)));

        const form = root.querySelector('[data-g-start]');
        form.querySelector('[name="new_ip"]').value = preflight.suggested_ip || '';
        const switchBox = form.querySelector('[name="switch_dns"]');
        switchBox.disabled = !plan.length;
        switchBox.checked = plan.length > 0;
        $('start-button').disabled = !preflight.ready;
        $('start-button').title = preflight.ready ? '' : 'Fix the failed checks first';
        panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    const connectForm = root.querySelector('[data-g-connect]');
    if (connectForm) {
        connectForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const submit = connectForm.querySelector('[type="submit"]');
            const original = submit.innerHTML;
            submit.disabled = true;
            submit.textContent = 'Checking… (up to a minute)';
            lastTarget = {
                host: connectForm.querySelector('[name="host"]').value.trim(),
                port: Number(connectForm.querySelector('[name="port"]').value) || 22,
                user: connectForm.querySelector('[name="user"]').value.trim() || 'root',
            };
            try {
                const keep = Array.from(keepFiles).sort();
                const result = await postAction(Object.assign({ action: 'preflight', keep }, lastTarget));
                lastKeep = keep;
                renderPreflight(result.preflight);
            } catch (error) {
                toast(error.message, 'error');
                $('result-panel').hidden = true;
            } finally {
                submit.disabled = false;
                submit.innerHTML = original;
            }
        });
    }

    const startForm = root.querySelector('[data-g-start]');
    if (startForm) {
        startForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            if (!lastTarget) return;
            const newIP = startForm.querySelector('[name="new_ip"]').value.trim();
            const switchDNS = startForm.querySelector('[name="switch_dns"]').checked;
            const question = 'Move this server to ' + lastTarget.host + ' (' + newIP + ')?' +
                (switchDNS ? ' Route 53 records switch automatically once every site answers there.' : ' DNS stays unchanged.') +
                (lastKeep.length ? ' ' + lastKeep.length + ' sites stay on this server.' : '');
            if (!window.confirm(question)) return;
            const submit = $('start-button');
            submit.disabled = true;
            try {
                const result = await postAction(Object.assign({ action: 'start', new_ip: newIP, switch_dns: switchDNS, keep: lastKeep, confirm: true }, lastTarget));
                toast(result.message);
                if (result.job) followJob(result.job.id, result.job.title);
            } catch (error) {
                toast(error.message, 'error');
                submit.disabled = false;
            }
        });
    }

    function followJob(id, title) {
        if (!window.SSCJobs || !jobPanel) return;
        window.SSCJobs.attach(jobPanel, id, {
            title,
            onFinish(job) {
                const ok = job.state === 'succeeded';
                toast(ok ? 'Migration finished.' : 'Migration ' + job.state + (job.error ? ': ' + job.error : '') + '.', ok ? 'success' : 'error');
            },
        });
        jobPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    root.querySelectorAll('[data-unix]').forEach((cell) => {
        const unix = Number(cell.getAttribute('data-unix'));
        if (unix) cell.textContent = new Date(unix * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
    });

    if (root.dataset.activeJob) followJob(root.dataset.activeJob);
    loadInventory(false);
})();
