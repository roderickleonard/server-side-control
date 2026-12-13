// Live dashboard: polls /dashboard/live and /dashboard/pm2 and draws the
// charts as plain SVG. Page swaps re-run this file, so it keeps one instance.
(function () {
    'use strict';

    if (window.SSCDashboard) {
        window.SSCDashboard.mount();
        return;
    }

    const SVG_NS = 'http://www.w3.org/2000/svg';
    const LIVE_EVERY_MS = 2000;
    const PM2_EVERY_MS = 5000;
    const WINDOW_MS = 5 * 60 * 1000;
    const COLORS = { cpu: '#1d6fe8', mem: '#7c3aed', rx: '#16a34a', tx: '#d97706' };

    let instance = null;

    function formatBytesPerSecond(value) {
        if (!Number.isFinite(value) || value <= 0) return '0 B/s';
        const units = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
        let index = 0;
        while (value >= 1024 && index < units.length - 1) {
            value /= 1024;
            index++;
        }
        return (value >= 100 || index === 0 ? Math.round(value) : value.toFixed(1)) + ' ' + units[index];
    }

    function formatMegabytes(bytes) {
        const mb = (bytes || 0) / (1024 * 1024);
        return mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : Math.round(mb) + ' MB';
    }

    function formatDuration(ms) {
        if (!Number.isFinite(ms) || ms <= 0) return '–';
        const seconds = Math.floor(ms / 1000);
        const days = Math.floor(seconds / 86400);
        const hours = Math.floor((seconds % 86400) / 3600);
        const minutes = Math.floor((seconds % 3600) / 60);
        if (days > 0) return days + 'd ' + hours + 'h';
        if (hours > 0) return hours + 'h ' + minutes + 'm';
        if (minutes > 0) return minutes + 'm';
        return seconds + 's';
    }

    function formatClock(ms) {
        const date = new Date(ms);
        return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    }

    function svgEl(name, attrs) {
        const node = document.createElementNS(SVG_NS, name);
        Object.entries(attrs || {}).forEach(([key, value]) => node.setAttribute(key, value));
        return node;
    }

    // Builds the "d" of a polyline (and its closed area) for values scaled to
    // the given box. xs are timestamps within [from, to].
    function pathFor(points, key, box, max, from, to) {
        const span = Math.max(to - from, 1);
        let line = '';
        points.forEach((point, index) => {
            const x = box.left + ((point.t - from) / span) * box.width;
            const ratio = max > 0 ? Math.min(point[key] / max, 1) : 0;
            const y = box.top + box.height - ratio * box.height;
            line += (index === 0 ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1);
        });
        if (!line) return { line: '', area: '' };
        const firstX = box.left + ((points[0].t - from) / span) * box.width;
        const lastX = box.left + ((points[points.length - 1].t - from) / span) * box.width;
        const base = box.top + box.height;
        return { line, area: line + 'L' + lastX.toFixed(1) + ' ' + base + 'L' + firstX.toFixed(1) + ' ' + base + 'Z' };
    }

    function drawSpark(svg, points, series, max) {
        if (!svg) return;
        svg.replaceChildren();
        if (points.length < 2) return;
        const to = points[points.length - 1].t;
        const from = Math.max(points[0].t, to - WINDOW_MS);
        const visible = points.filter((p) => p.t >= from);
        const box = { left: 0, top: 2, width: 120, height: 30 };
        series.forEach(({ key, color }) => {
            const { line, area } = pathFor(visible, key, box, max, from, to);
            svg.append(
                svgEl('path', { d: area, fill: color, 'fill-opacity': '0.12', stroke: 'none' }),
                svgEl('path', { d: line, fill: 'none', stroke: color, 'stroke-width': '1.6', 'vector-effect': 'non-scaling-stroke', 'stroke-linejoin': 'round' })
            );
        });
    }

    function drawChart(box, points, series, options) {
        const svg = box.querySelector('svg');
        svg.replaceChildren();
        const width = 600;
        const height = 180;
        const plot = { left: 0, top: 8, width: width, height: height - 22 };
        const to = points.length ? points[points.length - 1].t : Date.now();
        const from = to - WINDOW_MS;
        const visible = points.filter((p) => p.t >= from);
        const max = options.max || Math.max(1, ...visible.flatMap((p) => series.map((s) => p[s.key] || 0))) * 1.15;

        [0.25, 0.5, 0.75, 1].forEach((fraction) => {
            const y = plot.top + plot.height - fraction * plot.height;
            svg.append(svgEl('line', { x1: 0, x2: width, y1: y, y2: y, class: 'grid-line', 'vector-effect': 'non-scaling-stroke' }));
        });
        svg.append(svgEl('line', { x1: 0, x2: width, y1: plot.top + plot.height, y2: plot.top + plot.height, class: 'axis-line', 'vector-effect': 'non-scaling-stroke' }));

        series.forEach(({ key, color }) => {
            const { line, area } = pathFor(visible, key, plot, max, from, to);
            if (!line) return;
            svg.append(
                svgEl('path', { d: area, fill: color, 'fill-opacity': '0.10', stroke: 'none' }),
                svgEl('path', { d: line, fill: 'none', stroke: color, 'stroke-width': '2', 'vector-effect': 'non-scaling-stroke', 'stroke-linejoin': 'round' })
            );
        });

        box.dataset.max = String(max);
        box._chart = { visible, series, from, to, max, plot, format: options.format };
        // Y axis labels live in HTML so they are not stretched with the SVG.
        let axis = box.querySelector('.chart-axis');
        if (!axis) {
            axis = document.createElement('div');
            axis.className = 'chart-axis';
            box.append(axis);
        }
        axis.replaceChildren(...[1, 0.5].map((fraction) => {
            const label = document.createElement('span');
            label.style.top = ((plot.top + plot.height - fraction * plot.height) / height * 100) + '%';
            label.textContent = options.format(max * fraction);
            return label;
        }));
    }

    function bindChartHover(box) {
        const tip = box.querySelector('.chart-tip');
        let cursor = null;
        box.addEventListener('mousemove', (event) => {
            const chart = box._chart;
            if (!chart || !chart.visible.length) return;
            const rect = box.getBoundingClientRect();
            const ratio = Math.min(Math.max((event.clientX - rect.left) / rect.width, 0), 1);
            const at = chart.from + ratio * (chart.to - chart.from);
            let nearest = chart.visible[0];
            chart.visible.forEach((point) => {
                if (Math.abs(point.t - at) < Math.abs(nearest.t - at)) nearest = point;
            });
            const x = ((nearest.t - chart.from) / Math.max(chart.to - chart.from, 1)) * 600;
            const svg = box.querySelector('svg');
            if (!cursor || !svg.contains(cursor)) {
                cursor = svgEl('line', { class: 'cursor-line', y1: 0, y2: 180, 'vector-effect': 'non-scaling-stroke' });
                svg.append(cursor);
            }
            cursor.setAttribute('x1', x);
            cursor.setAttribute('x2', x);
            const rows = chart.series.map(({ key, label, color }) => {
                const row = document.createElement('div');
                const swatch = document.createElement('i');
                swatch.style.background = color;
                const text = document.createElement('span');
                text.textContent = label + ' ' + chart.format(nearest[key] || 0);
                row.append(swatch, text);
                return row;
            });
            const time = document.createElement('small');
            time.textContent = formatClock(nearest.t);
            tip.replaceChildren(time, ...rows);
            tip.hidden = false;
            const left = (x / 600) * rect.width;
            tip.style.left = Math.min(Math.max(left + 12, 0), rect.width - tip.offsetWidth - 4) + 'px';
        });
        box.addEventListener('mouseleave', () => {
            tip.hidden = true;
            if (cursor) cursor.remove();
            cursor = null;
        });
    }

    function statusClass(status) {
        if (status === 'online' || status === 'launching') return 'ok';
        if (status === 'errored') return 'bad';
        return 'idle';
    }

    function cell(text, className) {
        const td = document.createElement('td');
        if (className) td.className = className;
        if (text instanceof Node) td.append(text);
        else td.textContent = text;
        return td;
    }

    class Dashboard {
        constructor(root) {
            this.root = root;
            this.samples = [];
            this.lastT = 0;
            this.timers = [];
            this.stopped = false;
            this.pm2Processes = [];
            this.charts = {
                usage: root.querySelector('[data-chart="usage"]'),
                network: root.querySelector('[data-chart="network"]'),
            };
            Object.values(this.charts).forEach((box) => box && bindChartHover(box));
            const filter = root.querySelector('[data-pm2-filter]');
            if (filter) filter.addEventListener('input', () => this.renderPM2());
            this.onVisibility = () => {
                if (!document.hidden) {
                    this.pollLive();
                    this.pollPM2();
                }
            };
            document.addEventListener('visibilitychange', this.onVisibility);
        }

        start() {
            this.pollLive();
            this.pollPM2();
            this.timers.push(setInterval(() => this.pollLive(), LIVE_EVERY_MS));
            this.timers.push(setInterval(() => this.pollPM2(), PM2_EVERY_MS));
        }

        stop() {
            this.stopped = true;
            this.timers.forEach(clearInterval);
            this.timers = [];
            document.removeEventListener('visibilitychange', this.onVisibility);
        }

        alive() {
            if (this.stopped) return false;
            if (!document.body.contains(this.root)) {
                this.stop();
                return false;
            }
            return !document.hidden;
        }

        setLiveState(state, text) {
            const pill = this.root.querySelector('[data-live-state]');
            if (!pill) return;
            pill.dataset.state = state;
            pill.querySelector('[data-live-label]').textContent = text;
        }

        async pollLive() {
            if (!this.alive() || this.liveBusy) return;
            this.liveBusy = true;
            try {
                const response = await fetch(this.root.dataset.liveEndpoint + '?since=' + this.lastT, { headers: { Accept: 'application/json' }, cache: 'no-store' });
                if (response.redirected || !response.ok) throw new Error('HTTP ' + response.status);
                const data = await response.json();
                this.applyHost(data.host || {});
                if (!data.supported) {
                    this.setLiveState('off', 'Live charts need a Linux host');
                    this.root.querySelectorAll('.chart-empty').forEach((node) => { node.hidden = false; });
                    return;
                }
                this.root.querySelectorAll('.chart-empty').forEach((node) => { node.hidden = true; });
                (data.samples || []).forEach((sample) => this.samples.push(sample));
                if (this.samples.length) this.lastT = this.samples[this.samples.length - 1].t;
                const cutoff = this.lastT - WINDOW_MS;
                this.samples = this.samples.filter((sample) => sample.t >= cutoff);
                this.render();
                this.setLiveState('on', 'Live');
            } catch (error) {
                this.setLiveState('error', 'Reconnecting…');
            } finally {
                this.liveBusy = false;
            }
        }

        applyHost(host) {
            const set = (selector, text) => {
                const node = this.root.querySelector(selector);
                if (node && text !== undefined && text !== null && text !== '') node.textContent = text;
            };
            set('[data-host="uptime"]', host.uptime);
            if (host.cpu_cores) set('[data-kpi="load"]', 'load ' + Number(host.load1 || 0).toFixed(2) + ' · ' + host.cpu_cores + ' cores');
            if (host.mem_total_mb) set('[data-kpi="mem-detail"]', host.mem_used_mb + ' / ' + host.mem_total_mb + ' MB');
            if (host.disk_total_gb) {
                const pct = Math.round((host.disk_used_gb / host.disk_total_gb) * 100);
                set('[data-kpi="disk"]', pct + '%');
                set('[data-kpi="disk-detail"]', host.disk_used_gb + ' / ' + host.disk_total_gb + ' GB');
                const bar = this.root.querySelector('[data-kpi="disk-bar"]');
                if (bar) {
                    bar.style.width = Math.min(pct, 100) + '%';
                    bar.className = pct >= 85 ? 'is-danger' : pct >= 70 ? 'is-warn' : '';
                }
            }
        }

        render() {
            const latest = this.samples[this.samples.length - 1];
            if (!latest) return;
            const kpi = (name, text) => {
                const node = this.root.querySelector('[data-kpi="' + name + '"]');
                if (node) node.textContent = text;
            };
            kpi('cpu', latest.cpu.toFixed(0) + '%');
            kpi('mem', latest.mem.toFixed(0) + '%');
            kpi('rx', '↓ ' + formatBytesPerSecond(latest.rx));
            kpi('tx', '↑ ' + formatBytesPerSecond(latest.tx));
            drawSpark(this.root.querySelector('[data-spark="cpu"]'), this.samples, [{ key: 'cpu', color: COLORS.cpu }], 100);
            drawSpark(this.root.querySelector('[data-spark="mem"]'), this.samples, [{ key: 'mem', color: COLORS.mem }], 100);
            const netMax = Math.max(1, ...this.samples.map((s) => Math.max(s.rx, s.tx))) * 1.1;
            drawSpark(this.root.querySelector('[data-spark="net"]'), this.samples, [{ key: 'rx', color: COLORS.rx }, { key: 'tx', color: COLORS.tx }], netMax);
            if (this.charts.usage) {
                drawChart(this.charts.usage, this.samples, [
                    { key: 'cpu', label: 'CPU', color: COLORS.cpu },
                    { key: 'mem', label: 'Memory', color: COLORS.mem },
                ], { max: 100, format: (v) => Math.round(v) + '%' });
            }
            if (this.charts.network) {
                drawChart(this.charts.network, this.samples, [
                    { key: 'rx', label: 'In', color: COLORS.rx },
                    { key: 'tx', label: 'Out', color: COLORS.tx },
                ], { format: formatBytesPerSecond });
            }
        }

        async pollPM2() {
            if (!this.alive() || this.pm2Busy) return;
            this.pm2Busy = true;
            try {
                const response = await fetch(this.root.dataset.pm2Endpoint, { headers: { Accept: 'application/json' }, cache: 'no-store' });
                if (response.redirected || !response.ok) throw new Error('HTTP ' + response.status);
                const data = await response.json();
                this.pm2Processes = data.processes || [];
                this.pm2Errors = data.errors || [];
                ['online', 'stopped', 'errored'].forEach((key) => {
                    const node = this.root.querySelector('[data-pm2-count="' + key + '"]');
                    if (node) node.textContent = String(data[key] || 0);
                });
                this.renderPM2();
            } catch (error) {
                const note = this.root.querySelector('[data-pm2-errors]');
                if (note) {
                    note.hidden = false;
                    note.textContent = 'PM2 list could not be refreshed. Retrying…';
                }
            } finally {
                this.pm2Busy = false;
            }
        }

        renderPM2() {
            const body = this.root.querySelector('[data-pm2-rows]');
            if (!body) return;
            const term = (this.root.querySelector('[data-pm2-filter]')?.value || '').trim().toLowerCase();
            const rows = this.pm2Processes.filter((p) => !term || [p.name, p.user, p.site, p.status].join(' ').toLowerCase().includes(term));
            const now = Date.now();
            if (!rows.length) {
                const tr = document.createElement('tr');
                tr.className = 'placeholder-row';
                tr.append(cell(this.pm2Processes.length ? 'No process matches the filter.' : 'No PM2 processes are running for managed site users.'));
                tr.firstChild.colSpan = 8;
                body.replaceChildren(tr);
            } else {
                body.replaceChildren(...rows.map((p) => {
                    const tr = document.createElement('tr');
                    const name = document.createElement('div');
                    const title = document.createElement('span');
                    title.className = 'row-title';
                    title.textContent = p.name;
                    const sub = document.createElement('span');
                    sub.className = 'row-sub mono';
                    sub.textContent = '#' + p.id + (p.pid ? ' · pid ' + p.pid : '') + (p.node_version ? ' · node ' + p.node_version : '');
                    sub.title = p.cwd || '';
                    name.append(title, sub);

                    let site = document.createTextNode('–');
                    if (p.site) {
                        site = document.createElement('a');
                        site.href = p.site_href;
                        site.textContent = p.site;
                    }
                    const status = document.createElement('span');
                    status.className = 'pm2-status is-' + statusClass(p.status);
                    status.textContent = p.status || 'unknown';
                    const running = p.status === 'online' && p.uptime_since_ms > 0;
                    tr.append(
                        cell(name),
                        cell(site),
                        cell(p.user, 'muted-cell'),
                        cell(status),
                        cell((p.cpu || 0).toFixed(0) + '%', 'num'),
                        cell(formatMegabytes(p.memory_bytes), 'num'),
                        cell(String(p.restarts || 0), 'num' + (p.restarts > 10 ? ' warn-cell' : '')),
                        cell(running ? formatDuration(now - p.uptime_since_ms) : '–', 'num muted-cell')
                    );
                    return tr;
                }));
            }
            const note = this.root.querySelector('[data-pm2-errors]');
            if (note) {
                const errors = this.pm2Errors || [];
                note.hidden = errors.length === 0;
                note.textContent = errors.map((e) => e.user + ': ' + e.error).join(' · ');
            }
        }
    }

    function mount() {
        const root = document.querySelector('[data-dashboard]');
        if (instance && instance.root === root) return;
        if (instance) instance.stop();
        instance = null;
        if (!root) return;
        instance = new Dashboard(root);
        instance.start();
    }

    window.SSCDashboard = { mount };
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', mount);
    } else {
        mount();
    }
})();
