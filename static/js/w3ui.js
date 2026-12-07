/**
 * W3Panel UI helpers: color schemes, command palette (Ctrl/Cmd-K),
 * toast notifications, busy submit buttons, and click-to-copy.
 */
(function () {
    'use strict';

    var SCHEMES = ['evergreen', 'ocean', 'violet', 'slate', 'classic'];

    function applyScheme(scheme) {
        var normalized = SCHEMES.indexOf(scheme) !== -1 ? scheme : 'evergreen';
        document.documentElement.setAttribute('data-w3-scheme', normalized);
        try {
            localStorage.setItem('w3panel-scheme', normalized);
        } catch (e) {}
        document.querySelectorAll('[data-w3-scheme-choice]').forEach(function (btn) {
            btn.setAttribute('aria-pressed', btn.getAttribute('data-w3-scheme-choice') === normalized ? 'true' : 'false');
        });
        return normalized;
    }

    window.w3SetScheme = applyScheme;

    window.w3Toast = function (message, type, title) {
        type = type || 'info';
        var host = document.getElementById('w3-toast-host');
        if (!host) {
            host = document.createElement('div');
            host.id = 'w3-toast-host';
            host.className = 'w3-toast-host';
            document.body.appendChild(host);
        }
        var el = document.createElement('div');
        el.className = 'w3-toast w3-toast-' + type;
        el.setAttribute('role', type === 'error' ? 'alert' : 'status');

        var iconClass = type === 'success' ? 'ti-circle-check' : (type === 'error' ? 'ti-alert-circle' : (type === 'warning' ? 'ti-alert-triangle' : 'ti-info-circle'));
        var icon = document.createElement('i');
        icon.className = 'ti ' + iconClass + ' w3-toast-ic';
        icon.setAttribute('aria-hidden', 'true');
        el.appendChild(icon);

        var body = document.createElement('div');
        body.className = 'w3-toast-body';
        if (title) {
            var strong = document.createElement('strong');
            strong.textContent = title + ' ';
            body.appendChild(strong);
        }
        body.appendChild(document.createTextNode(String(message || '')));
        el.appendChild(body);

        var closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'w3-toast-close';
        closeBtn.setAttribute('aria-label', 'Dismiss');
        closeBtn.innerHTML = '<i class="ti ti-x"></i>';
        closeBtn.addEventListener('click', function () {
            if (el.parentNode) el.parentNode.removeChild(el);
        });
        el.appendChild(closeBtn);

        host.appendChild(el);
        var delay = type === 'error' ? 6000 : 3500;
        setTimeout(function () { el.classList.add('w3-toast-hide'); }, delay);
        setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, delay + 300);
        return el;
    };

    window.w3Busy = function (btn, busy) {
        if (!btn) return;
        if (busy) {
            if (btn.dataset.w3Busy === '1') return;
            btn.dataset.w3Busy = '1';
            btn.dataset.w3PrevHtml = btn.innerHTML;
            btn.disabled = true;
            btn.setAttribute('aria-busy', 'true');
            btn.classList.add('opacity-70', 'cursor-wait');
            var label = btn.dataset.w3BusyText || 'Working…';
            btn.innerHTML = '<i class="ti ti-loader-2 animate-spin"></i> <span>' + label.replace(/[<>&"]/g, '') + '</span>';
        } else if (btn.dataset.w3Busy === '1') {
            btn.disabled = false;
            btn.removeAttribute('aria-busy');
            btn.classList.remove('opacity-70', 'cursor-wait');
            btn.innerHTML = btn.dataset.w3PrevHtml || btn.innerHTML;
            delete btn.dataset.w3Busy;
            delete btn.dataset.w3PrevHtml;
        }
    };

    window.w3CopyText = function (el, value) {
        var text = (value || (el && el.textContent) || '').trim();
        if (!text) return;
        function done() {
            window.w3Toast('Copied: ' + text, 'success');
            if (el) {
                el.classList.add('w3-copied');
                setTimeout(function () { el.classList.remove('w3-copied'); }, 1200);
            }
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(done).catch(function () {
                fallbackCopy(text);
                done();
            });
        } else {
            fallbackCopy(text);
            done();
        }
    };

    function fallbackCopy(text) {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand('copy'); } catch (e) {}
        document.body.removeChild(ta);
    }

    document.addEventListener('DOMContentLoaded', function () {
        // Sync active color scheme buttons
        var currentScheme = document.documentElement.getAttribute('data-w3-scheme') || 'evergreen';
        applyScheme(currentScheme);

        // Color scheme popover
        var schemeTrigger = document.getElementById('w3-scheme-trigger');
        var schemePanel = document.getElementById('w3-scheme-panel');
        if (schemeTrigger && schemePanel) {
            schemeTrigger.addEventListener('click', function (e) {
                e.stopPropagation();
                var willOpen = schemePanel.classList.contains('hidden');
                schemePanel.classList.toggle('hidden', !willOpen);
                schemeTrigger.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
            });
            schemePanel.querySelectorAll('[data-w3-scheme-choice]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    applyScheme(btn.getAttribute('data-w3-scheme-choice'));
                });
            });
            document.addEventListener('click', function (e) {
                if (!schemePanel.classList.contains('hidden') && !schemePanel.contains(e.target) && !schemeTrigger.contains(e.target)) {
                    schemePanel.classList.add('hidden');
                    schemeTrigger.setAttribute('aria-expanded', 'false');
                }
            });
        }

        window.addEventListener('storage', function (e) {
            if (e.key === 'w3panel-scheme') {
                applyScheme(e.newValue || 'evergreen');
            } else if (e.key === 'w3panel-theme' && typeof window.updateThemeUI === 'function') {
                window.updateThemeUI(e.newValue || 'light');
            }
        });

        // Prevent duplicate POST submissions on non-confirmed forms
        document.addEventListener('submit', function (e) {
            var form = e.target;
            if (!form || (form.method || '').toLowerCase() !== 'post' || form.dataset.w3NoBusy !== undefined) return;
            var btn = e.submitter || form.querySelector('button[type="submit"]:not([disabled])');
            if (btn && !btn.dataset.w3Busy) {
                window.w3Busy(btn, true);
            }
        });

        // Click-to-copy elements
        document.querySelectorAll('[data-w3-copy]').forEach(function (el) {
            el.addEventListener('click', function () {
                window.w3CopyText(el, el.getAttribute('data-w3-copy'));
            });
        });

        // Command palette (Ctrl/Cmd-K)
        var overlay = document.getElementById('w3-cmdk-overlay');
        var input = document.getElementById('w3-cmdk-input');
        var results = document.getElementById('w3-cmdk-results');
        var emptyState = document.getElementById('w3-cmdk-empty');
        var trigger = document.getElementById('w3-cmdk-trigger');
        if (!overlay || !input || !results) return;

        var indexed = [];
        var filtered = [];
        var activeIdx = 0;

        function buildIndex() {
            var seen = {};
            indexed = [];
            var navLinks = document.querySelectorAll('aside nav a[href]');
            navLinks.forEach(function (a) {
                var href = a.getAttribute('href');
                if (!href || href === '#' || seen[href]) return;
                seen[href] = true;
                var labelEl = a.querySelector('span');
                var label = (labelEl ? labelEl.textContent : a.textContent || '').replace(/\s+/g, ' ').trim();
                if (!label) return;
                var iconEl = a.querySelector('i.ti');
                var icon = iconEl ? iconEl.className : 'ti ti-arrow-right';
                var section = a.closest('.sidebar-section');
                var groupEl = section ? section.querySelector('.sidebar-section-toggle span') : null;
                var group = groupEl ? groupEl.textContent.trim() : 'Navigation';
                indexed.push({
                    label: label,
                    href: href,
                    icon: icon,
                    group: group,
                    external: a.getAttribute('target') === '_blank'
                });
            });
            indexed.push({
                label: 'Toggle Dark / Light Theme',
                action: function () { if (typeof window.toggleTheme === 'function') window.toggleTheme(); },
                icon: 'ti ti-contrast',
                group: 'Appearance'
            });
            SCHEMES.forEach(function (s) {
                indexed.push({
                    label: 'Color Scheme: ' + s.charAt(0).toUpperCase() + s.slice(1),
                    action: function () { applyScheme(s); },
                    icon: 'ti ti-palette',
                    group: 'Appearance'
                });
            });
        }

        function renderCmdk() {
            results.innerHTML = '';
            if (!filtered.length) {
                if (emptyState) emptyState.classList.remove('hidden');
                return;
            }
            if (emptyState) emptyState.classList.add('hidden');
            var lastGroup = null;
            filtered.forEach(function (item, idx) {
                if (item.group !== lastGroup) {
                    var gl = document.createElement('div');
                    gl.className = 'w3-cmdk-group';
                    gl.textContent = item.group;
                    results.appendChild(gl);
                    lastGroup = item.group;
                }
                var row = document.createElement(item.href ? 'a' : 'button');
                if (item.href) {
                    row.href = item.href;
                    if (item.external) {
                        row.target = '_blank';
                        row.rel = 'noopener noreferrer';
                    }
                } else {
                    row.type = 'button';
                }
                row.className = 'w3-cmdk-item' + (idx === activeIdx ? ' is-active' : '');
                row.dataset.idx = String(idx);

                var ic = document.createElement('i');
                ic.className = item.icon + ' text-sm shrink-0';
                row.appendChild(ic);

                var span = document.createElement('span');
                span.className = 'flex-1 truncate text-left';
                span.textContent = item.label;
                row.appendChild(span);

                if (item.external) {
                    var ext = document.createElement('i');
                    ext.className = 'ti ti-external-link text-xs opacity-60';
                    row.appendChild(ext);
                }

                row.addEventListener('click', function (ev) {
                    if (item.action) {
                        ev.preventDefault();
                        item.action();
                    }
                    closeCmdk();
                });
                row.addEventListener('mouseenter', function () {
                    activeIdx = idx;
                    syncActiveRow();
                });
                results.appendChild(row);
            });
        }

        function syncActiveRow() {
            results.querySelectorAll('.w3-cmdk-item').forEach(function (row) {
                var idx = Number(row.dataset.idx);
                row.classList.toggle('is-active', idx === activeIdx);
                if (idx === activeIdx) row.scrollIntoView({ block: 'nearest' });
            });
        }

        function filterCmdk(query) {
            var q = (query || '').trim().toLowerCase();
            filtered = !q ? indexed.slice(0, 20) : indexed.filter(function (it) {
                return it.label.toLowerCase().indexOf(q) !== -1 || it.group.toLowerCase().indexOf(q) !== -1;
            }).slice(0, 24);
            activeIdx = 0;
            renderCmdk();
        }

        function openCmdk() {
            if (!indexed.length) buildIndex();
            overlay.classList.remove('hidden');
            input.value = '';
            filterCmdk('');
            setTimeout(function () { input.focus(); }, 10);
        }

        function closeCmdk() {
            overlay.classList.add('hidden');
        }

        window.w3OpenCommandPalette = openCmdk;

        if (trigger) {
            trigger.addEventListener('click', openCmdk);
        }

        overlay.addEventListener('click', function (e) {
            if (e.target === overlay) closeCmdk();
        });

        input.addEventListener('input', function () {
            filterCmdk(input.value);
        });

        input.addEventListener('keydown', function (e) {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                if (filtered.length) {
                    activeIdx = (activeIdx + 1) % filtered.length;
                    syncActiveRow();
                }
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                if (filtered.length) {
                    activeIdx = (activeIdx - 1 + filtered.length) % filtered.length;
                    syncActiveRow();
                }
            } else if (e.key === 'Enter') {
                e.preventDefault();
                var item = filtered[activeIdx];
                if (item) {
                    if (item.action) {
                        item.action();
                        closeCmdk();
                    } else if (item.href) {
                        closeCmdk();
                        if (item.external) {
                            window.open(item.href, '_blank', 'noopener,noreferrer');
                        } else {
                            window.location.href = item.href;
                        }
                    }
                }
            } else if (e.key === 'Escape') {
                closeCmdk();
            }
        });

        document.addEventListener('keydown', function (e) {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                if (overlay.classList.contains('hidden')) openCmdk();
                else closeCmdk();
            } else if (e.key === 'Escape' && !overlay.classList.contains('hidden')) {
                closeCmdk();
            }
        });
    });
})();
