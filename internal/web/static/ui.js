// Shared UI components: custom dropdowns, dialogs and the navigation progress bar.
(function () {
    'use strict';

    // ── Custom select ─────────────────────────────────────────────────────
    // Every <select> is paired with a styled button + listbox. The native
    // element stays in the form (visually hidden) so values, `required`
    // validation and change listeners keep working unchanged.

    const SEARCH_THRESHOLD = 8;
    const nativeValue = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
    const nativeIndex = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'selectedIndex');
    let openInstance = null;
    let uid = 0;

    function optionLabel(option) {
        return (option.getAttribute('data-label') || option.textContent || '').trim();
    }

    class CustomSelect {
        constructor(select) {
            this.select = select;
            this.id = 'cs-' + (++uid);
            this.activeIndex = -1;
            this.typed = '';
            this.typedTimer = 0;
            this.build();
            this.patchValueSetters();
            this.render();
            select.addEventListener('change', () => this.render());
            new MutationObserver(() => this.render()).observe(select, { childList: true, subtree: true, attributes: true, attributeFilter: ['disabled', 'selected', 'label'] });
        }

        build() {
            const select = this.select;
            const wrapper = document.createElement('div');
            wrapper.className = 'cs';
            if (select.classList.contains('form-select-sm') || select.closest('.compact-form, .inline-form, .table-theme')) {
                wrapper.classList.add('cs-sm');
            }
            select.parentNode.insertBefore(wrapper, select);
            wrapper.appendChild(select);
            select.classList.add('cs-native');
            select.tabIndex = -1;
            select.setAttribute('aria-hidden', 'true');

            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'cs-button';
            button.setAttribute('aria-haspopup', 'listbox');
            button.setAttribute('aria-expanded', 'false');
            button.setAttribute('aria-controls', this.id + '-list');
            const labelledBy = select.closest('label');
            if (labelledBy) {
                const caption = labelledBy.querySelector('span');
                if (caption) button.setAttribute('aria-label', caption.textContent.trim());
            }
            button.innerHTML = '<span class="cs-value"></span><i class="bi bi-chevron-down cs-caret" aria-hidden="true"></i>';
            wrapper.appendChild(button);

            const popover = document.createElement('div');
            popover.className = 'cs-popover';
            popover.hidden = true;
            popover.innerHTML = '<div class="cs-search" hidden><i class="bi bi-search"></i><input type="text" autocomplete="off" spellcheck="false" placeholder="Search…"></div><ul class="cs-list" role="listbox" tabindex="-1"></ul><div class="cs-empty" hidden>No matches</div>';
            popover.querySelector('.cs-list').id = this.id + '-list';
            wrapper.appendChild(popover);

            this.wrapper = wrapper;
            this.button = button;
            this.popover = popover;
            this.list = popover.querySelector('.cs-list');
            this.search = popover.querySelector('.cs-search input');

            button.addEventListener('click', () => (this.isOpen() ? this.close() : this.open()));
            button.addEventListener('keydown', (event) => this.onButtonKey(event));
            this.search.addEventListener('input', () => this.filter());
            this.search.addEventListener('keydown', (event) => this.onListKey(event));
            this.list.addEventListener('keydown', (event) => this.onListKey(event));
            this.list.addEventListener('mousemove', (event) => {
                const item = event.target.closest('.cs-option');
                if (item && !item.classList.contains('is-disabled')) this.setActive(this.items().indexOf(item));
            });
            this.list.addEventListener('click', (event) => {
                const item = event.target.closest('.cs-option');
                if (item && !item.classList.contains('is-disabled')) this.choose(item);
            });
            if (select.form) {
                select.form.addEventListener('reset', () => setTimeout(() => this.render()));
            }
            // Native validation bubbles point at the hidden select: open ours instead.
            select.addEventListener('invalid', (event) => {
                event.preventDefault();
                wrapper.classList.add('is-invalid');
                button.focus();
            });
        }

        patchValueSetters() {
            const self = this;
            Object.defineProperty(this.select, 'value', {
                configurable: true,
                get() { return nativeValue.get.call(this); },
                set(v) { nativeValue.set.call(this, v); self.render(); },
            });
            Object.defineProperty(this.select, 'selectedIndex', {
                configurable: true,
                get() { return nativeIndex.get.call(this); },
                set(v) { nativeIndex.set.call(this, v); self.render(); },
            });
        }

        render() {
            const select = this.select;
            const selected = select.options[nativeIndex.get.call(select)];
            const valueNode = this.button.querySelector('.cs-value');
            const placeholder = !selected || (selected.value === '' && select.options.length > 1);
            valueNode.textContent = selected ? optionLabel(selected) : 'Select…';
            this.button.classList.toggle('is-placeholder', placeholder);
            this.button.disabled = select.disabled;
            this.wrapper.classList.toggle('is-disabled', select.disabled);
            if (selected && selected.value !== '') this.wrapper.classList.remove('is-invalid');
            if (this.isOpen()) this.renderList();
        }

        renderList() {
            const select = this.select;
            const current = nativeValue.get.call(select);
            const fragment = document.createDocumentFragment();
            const appendOption = (option) => {
                const item = document.createElement('li');
                item.className = 'cs-option';
                item.setAttribute('role', 'option');
                item.dataset.value = option.value;
                item.dataset.index = String(option.index);
                const hint = option.getAttribute('data-hint');
                item.innerHTML = '<span class="cs-option-label"></span>' + (hint ? '<span class="cs-option-hint"></span>' : '') + '<i class="bi bi-check2 cs-check"></i>';
                item.querySelector('.cs-option-label').textContent = optionLabel(option);
                if (hint) item.querySelector('.cs-option-hint').textContent = hint;
                if (option.disabled) item.classList.add('is-disabled');
                if (option.value === current && option.selected) {
                    item.classList.add('is-selected');
                    item.setAttribute('aria-selected', 'true');
                }
                fragment.appendChild(item);
            };
            Array.from(select.children).forEach((child) => {
                if (child.tagName === 'OPTGROUP') {
                    const heading = document.createElement('li');
                    heading.className = 'cs-group';
                    heading.setAttribute('role', 'presentation');
                    heading.textContent = child.label;
                    fragment.appendChild(heading);
                    Array.from(child.children).forEach(appendOption);
                } else if (child.tagName === 'OPTION') {
                    appendOption(child);
                }
            });
            this.list.replaceChildren(fragment);
            this.popover.querySelector('.cs-search').hidden = select.options.length < SEARCH_THRESHOLD;
            this.filter();
        }

        items() {
            return Array.from(this.list.querySelectorAll('.cs-option')).filter((item) => !item.hidden);
        }

        filter() {
            const term = (this.search.value || '').trim().toLowerCase();
            let visible = 0;
            this.list.querySelectorAll('.cs-option').forEach((item) => {
                const match = !term || item.textContent.toLowerCase().includes(term);
                item.hidden = !match;
                if (match) visible++;
            });
            this.list.querySelectorAll('.cs-group').forEach((group) => {
                let next = group.nextElementSibling;
                let any = false;
                while (next && !next.classList.contains('cs-group')) {
                    if (!next.hidden) any = true;
                    next = next.nextElementSibling;
                }
                group.hidden = !any;
            });
            this.popover.querySelector('.cs-empty').hidden = visible > 0;
            const items = this.items();
            const selectedIndex = items.findIndex((item) => item.classList.contains('is-selected'));
            this.setActive(term ? items.findIndex((item) => !item.classList.contains('is-disabled')) : selectedIndex);
        }

        setActive(index) {
            const items = this.items();
            items.forEach((item) => item.classList.remove('is-active'));
            this.activeIndex = index;
            const item = items[index];
            if (item) {
                item.classList.add('is-active');
                item.id = this.id + '-opt';
                this.list.setAttribute('aria-activedescendant', item.id);
                item.scrollIntoView({ block: 'nearest' });
            }
        }

        move(delta) {
            const items = this.items();
            if (!items.length) return;
            let index = this.activeIndex;
            for (let step = 0; step < items.length; step++) {
                index = (index + delta + items.length) % items.length;
                if (!items[index].classList.contains('is-disabled')) break;
            }
            this.setActive(index);
        }

        isOpen() {
            return !this.popover.hidden;
        }

        open() {
            if (this.select.disabled) return;
            if (openInstance && openInstance !== this) openInstance.close();
            openInstance = this;
            this.search.value = '';
            this.renderList();
            this.popover.hidden = false;
            this.wrapper.classList.add('is-open');
            this.button.setAttribute('aria-expanded', 'true');
            const rect = this.button.getBoundingClientRect();
            const below = window.innerHeight - rect.bottom;
            this.wrapper.classList.toggle('drop-up', below < 280 && rect.top > below);
            if (!this.popover.querySelector('.cs-search').hidden) {
                this.search.focus();
            } else {
                this.list.focus();
            }
        }

        close(focusButton) {
            if (!this.isOpen()) return;
            this.popover.hidden = true;
            this.wrapper.classList.remove('is-open', 'drop-up');
            this.button.setAttribute('aria-expanded', 'false');
            if (openInstance === this) openInstance = null;
            if (focusButton) this.button.focus();
        }

        choose(item) {
            const option = this.select.options[parseInt(item.dataset.index, 10)];
            if (!option || option.disabled) return;
            const changed = !option.selected;
            nativeIndex.set.call(this.select, option.index);
            this.render();
            this.close(true);
            if (changed) {
                this.select.dispatchEvent(new Event('input', { bubbles: true }));
                this.select.dispatchEvent(new Event('change', { bubbles: true }));
            }
        }

        onButtonKey(event) {
            if (['ArrowDown', 'ArrowUp', 'Enter', ' '].includes(event.key)) {
                event.preventDefault();
                this.open();
                return;
            }
            if (event.key.length === 1 && /\S/.test(event.key)) {
                this.typeAhead(event.key);
            }
        }

        typeAhead(char) {
            clearTimeout(this.typedTimer);
            this.typed += char.toLowerCase();
            this.typedTimer = setTimeout(() => { this.typed = ''; }, 600);
            const match = Array.from(this.select.options).find((option) => !option.disabled && optionLabel(option).toLowerCase().startsWith(this.typed));
            if (match && !match.selected) {
                nativeIndex.set.call(this.select, match.index);
                this.render();
                this.select.dispatchEvent(new Event('change', { bubbles: true }));
            }
        }

        onListKey(event) {
            switch (event.key) {
                case 'ArrowDown': event.preventDefault(); this.move(1); break;
                case 'ArrowUp': event.preventDefault(); this.move(-1); break;
                case 'Home': event.preventDefault(); this.setActive(0); break;
                case 'End': event.preventDefault(); this.setActive(this.items().length - 1); break;
                case 'Enter': {
                    event.preventDefault();
                    const item = this.items()[this.activeIndex];
                    if (item) this.choose(item);
                    break;
                }
                case 'Escape': event.preventDefault(); this.close(true); break;
                case 'Tab': this.close(false); break;
                default:
                    if (event.target === this.list && event.key.length === 1) {
                        const items = this.items();
                        const index = items.findIndex((item) => item.textContent.trim().toLowerCase().startsWith(event.key.toLowerCase()));
                        if (index >= 0) this.setActive(index);
                    }
            }
        }
    }

    function enhanceSelects(root) {
        (root || document).querySelectorAll('select:not([multiple]):not([size]):not([data-native])').forEach((select) => {
            if (!select._customSelect) select._customSelect = new CustomSelect(select);
        });
    }

    document.addEventListener('mousedown', (event) => {
        if (openInstance && !openInstance.wrapper.contains(event.target)) openInstance.close(false);
    });
    window.addEventListener('resize', () => openInstance && openInstance.close(false));

    // ── Dialogs ───────────────────────────────────────────────────────────
    // <button data-dialog-open="id" data-fill-*> opens <dialog id>; values in
    // data-fill-<name> attributes are copied into [data-fill="<name>"] targets.

    document.addEventListener('click', (event) => {
        const opener = event.target.closest('[data-dialog-open]');
        if (opener) {
            const dialog = document.getElementById(opener.getAttribute('data-dialog-open'));
            if (!dialog || typeof dialog.showModal !== 'function') return;
            event.preventDefault();
            dialog.querySelectorAll('form').forEach((form) => form.reset());
            Array.from(opener.attributes).forEach((attr) => {
                if (!attr.name.startsWith('data-fill-')) return;
                const key = attr.name.slice('data-fill-'.length);
                dialog.querySelectorAll('[data-fill="' + key + '"]').forEach((target) => {
                    if ('value' in target && target.tagName !== 'BUTTON') {
                        target.value = attr.value;
                    } else {
                        target.textContent = attr.value;
                    }
                });
            });
            dialog.showModal();
            const focusTarget = dialog.querySelector('[autofocus], input:not([type=hidden]):not([readonly]), button');
            if (focusTarget) focusTarget.focus();
            return;
        }
        const closer = event.target.closest('[data-dialog-close]');
        if (closer) {
            const dialog = closer.closest('dialog');
            if (dialog) dialog.close();
            return;
        }
        if (event.target.tagName === 'DIALOG' && event.target.open) {
            const rect = event.target.getBoundingClientRect();
            const inside = event.clientX >= rect.left && event.clientX <= rect.right && event.clientY >= rect.top && event.clientY <= rect.bottom;
            if (!inside) event.target.close();
        }
    });

    // ── Confirmation for plain forms ─────────────────────────────────────
    // Streamed forms ask on their own; every other form with
    // data-confirm-message asks here, before the AJAX layer sends it.
    document.addEventListener('submit', (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement) || !form.dataset.confirmMessage) return;
        if (form.classList.contains('site-action-stream-form')) return;
        if (!window.confirm(form.dataset.confirmMessage)) {
            event.preventDefault();
            event.stopImmediatePropagation();
        }
    }, true);

    // ── Copy buttons ─────────────────────────────────────────────────────
    // A button with data-copy-target copies the value of that input.
    document.addEventListener('click', async (event) => {
        const button = event.target.closest('[data-copy-target]');
        if (!button) return;
        const field = document.getElementById(button.dataset.copyTarget);
        if (!field) return;
        const label = button.innerHTML;
        try {
            await navigator.clipboard.writeText(field.value);
            button.textContent = 'Copied';
        } catch (_) {
            field.select();
            button.textContent = 'Press Ctrl+C';
        }
        setTimeout(() => { button.innerHTML = label; }, 1800);
    });

    // ── Navigation progress ──────────────────────────────────────────────
    // Server-rendered pages can take a moment; show that the click registered.

    const bar = document.createElement('div');
    bar.className = 'nav-progress';
    document.addEventListener('DOMContentLoaded', () => document.body.appendChild(bar));
    let barTimer = 0;
    function startProgress() {
        clearTimeout(barTimer);
        barTimer = setTimeout(() => {
            bar.classList.add('is-active');
            // Links that answer with a download never unload the page.
            barTimer = setTimeout(stopProgress, 15000);
        }, 120);
    }
    function stopProgress() {
        clearTimeout(barTimer);
        bar.classList.remove('is-active');
    }
    document.addEventListener('click', (event) => {
        const link = event.target.closest('a[href]');
        if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        if (link.target && link.target !== '_self') return;
        if (link.hasAttribute('download')) return;
        const url = new URL(link.href, window.location.href);
        if (url.origin !== window.location.origin || (url.pathname === window.location.pathname && url.search === window.location.search && url.hash)) return;
        startProgress();
    });
    document.addEventListener('submit', (event) => {
        const form = event.target;
        if (!event.defaultPrevented && form.method.toLowerCase() === 'get') startProgress();
    });
    window.addEventListener('pageshow', stopProgress);

    // ── Boot ─────────────────────────────────────────────────────────────

    function boot(root) {
        enhanceSelects(root);
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => boot(document));
    } else {
        boot(document);
    }
    document.addEventListener('psk:content-loaded', () => boot(document));
    new MutationObserver((records) => {
        for (const record of records) {
            for (const node of record.addedNodes) {
                if (node.nodeType !== 1) continue;
                if (node.tagName === 'SELECT' || node.querySelector('select')) {
                    boot(node.tagName === 'SELECT' ? node.parentNode : node);
                }
            }
        }
    }).observe(document.documentElement, { childList: true, subtree: true });

    window.SSCUI = { enhanceSelects };
})();
