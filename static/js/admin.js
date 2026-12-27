// The admin view. Every call carries the secret in a header; nothing is stored
// server-side, and the secret lives in sessionStorage for this tab only.
//
// Two rules shape this file, both learned from the page it replaces:
//
//   1. Every action shows its own state on the row it belongs to: working, then the
//      result, or the reason it failed. A message at the top of a long page is not
//      feedback for a button at the bottom of it, and a click that changes nothing on
//      screen is indistinguishable from a dead button.
//   2. Nothing asks the browser to confirm. A suppressed confirm dialog returns false
//      and the click then does nothing at all - no request, no message - which is the
//      same defect wearing a different cause. Confirmation is drawn in the page.
//
// The rows carry their actions in data attributes and one delegated listener per
// table body handles them, so a row drawn later is live by construction.
(function () {
    'use strict';

    var STORAGE_KEY = 'arsenal-admin-secret';
    var CONFIG = window.ARSENAL_ADMIN || {};
    var HEADER = CONFIG.header || 'X-Arsenal-Admin';

    function el(id) { return document.getElementById(id); }

    var secretInput = el('secret');
    var unlockButton = el('unlockBtn');
    var loginMessage = el('loginMessage');
    var loginBox = el('loginBox');
    var panels = el('panels');
    var summaryLine = el('summaryLine');
    var banner = el('banner');
    var keyBox = el('keyBox');
    var requestsBody = document.querySelector('#requestsTable tbody');
    var callersBody = document.querySelector('#callersTable tbody');
    var pilotBody = document.querySelector('#pilotTable tbody');
    var usageBody = document.querySelector('#usageTable tbody');
    var runsBody = document.querySelector('#runsTable tbody');
    var eventsBody = document.querySelector('#eventsTable tbody');
    var deletionsBody = document.querySelector('#deletionsTable tbody');
    var opsBody = document.querySelector('#opsBody');
    var opsSetsBody = document.querySelector('#opsSetsTable tbody');
    var opsLine = el('opsLine');
    var opsLog = el('opsLog');

    var state = {
        secret: '',
        plans: [],
        defaultPlan: 'free',
        requests: [],
        callers: [],
        pilot: { requests: [], announcements: {}, notifier: {}, total: 0 },
        session: null,
        view: {
            reqMode: 'waiting',
            reqSearch: '',
            callerSearch: '',
            callerSort: 'recent',
            callerPage: 1,
            callerPageSize: 8,
            expanded: {},
            tab: 'usage',
            usageLabel: '',
            runProgram: ''
        },
        cache: { usage: null, runs: null, events: null, deletions: null, ops: null }
    };

    function say(element, text, kind) {
        if (!element) { return; }
        element.textContent = text || '';
        element.className = 'access-message ' + (kind || '');
    }

    // A bare number tells a reader nothing and sends them looking in the wrong place: a 410
    // from a removed preview deployment reads as a broken password. Each status gets a
    // sentence that names what to do about it.
    var STATUS_SENTENCES = {
        400: 'The server refused the values. Nothing was changed.',
        401: 'The admin secret was refused. Paste it again, and check it is the one this deployment holds.',
        403: 'The admin secret was accepted but this action is not allowed for it.',
        404: 'That record is not in this deployment any more. Refresh to see what is there now.',
        409: 'The server says that is already the case. Refresh to see the current state.',
        410: 'This deployment is gone. You are on an address that no longer exists - use https://pct-nsm.vercel.app/admin.',
        429: 'Too many admin attempts. Wait a moment and try again.',
        502: 'The server could not be reached. Try again.',
        503: 'The server is not configured for this. Nothing was changed.'
    };

    function statusSentence(status) {
        if (STATUS_SENTENCES[status]) { return STATUS_SENTENCES[status]; }
        if (status >= 500) {
            return 'The server failed (' + status + '). Nothing was changed; try again, and if it ' +
                'keeps failing the deployment is the thing to look at.';
        }
        return 'The request was refused (' + status + '). Nothing was changed.';
    }

    function api(path, options) {
        var settings = options || {};
        var headers = { 'Content-Type': 'application/json' };
        headers[HEADER] = state.secret;
        return fetch(path, {
            method: settings.method || 'GET',
            headers: headers,
            body: settings.body ? JSON.stringify(settings.body) : undefined
        }).then(function (response) {
            return response.json().catch(function () { return null; }).then(function (payload) {
                if (response.ok && payload) {
                    return payload.result;
                }
                var message = payload && payload.error && payload.error.message
                    ? payload.error.message
                    : statusSentence(response.status);
                var error = new Error(message);
                error.status = response.status;
                error.reason = payload && payload.error && payload.error.detail
                    ? payload.error.detail.reason : null;
                throw error;
            });
        });
    }

    // ---------------------------------------------------------------- small helpers
    function node(tag, attrs, children) {
        var element = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (key) {
            var value = attrs[key];
            if (value === null || value === undefined || value === false) { return; }
            if (key === 'text') { element.textContent = value; }
            else if (key === 'class') { element.className = value; }
            else if (key === 'on') {
                Object.keys(value).forEach(function (name) {
                    element.addEventListener(name, value[name]);
                });
            } else { element.setAttribute(key, value); }
        });
        (children || []).forEach(function (child) {
            if (child === null || child === undefined || child === false) { return; }
            element.appendChild(typeof child === 'string'
                ? document.createTextNode(child) : child);
        });
        return element;
    }

    function textCell(row, text, className) {
        var cell = document.createElement('td');
        cell.textContent = text == null || text === '' ? '—' : String(text);
        if (className) { cell.className = className; }
        row.appendChild(cell);
        return cell;
    }

    /* Below 700px each row becomes a card, and a card needs its own labels: the table
     * header is not on screen beside it. The label is the header the column had. */
    function labelCells(row, labels) {
        Array.prototype.forEach.call(row.children, function (cell, index) {
            cell.setAttribute('data-label', labels[index] || '');
        });
    }

    /* A timestamp a person reads: a day and a time, not an ISO string that wraps in
     * the middle of the token inside a narrow table cell. */
    var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
                  'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

    function whenShort(value) {
        var text = String(value || '');
        if (text.length < 10) { return text; }
        var month = MONTHS[Number(text.slice(5, 7)) - 1] || '';
        var day = String(Number(text.slice(8, 10)));
        if (text.length >= 16) {
            return day + ' ' + month + ', ' + text.slice(11, 16);
        }
        return day + ' ' + month;
    }

    function dayOnly(value) {
        var text = String(value || '');
        if (text.length < 10) { return text; }
        return String(Number(text.slice(8, 10))) + ' ' + (MONTHS[Number(text.slice(5, 7)) - 1] || '');
    }

    function plural(count, one, many) {
        return count === 1 ? one : many;
    }

    function setCount(element, value) {
        if (!element) { return; }
        element.textContent = String(value);
        element.className = 'access-attention-number' + (value > 0 ? ' hot' : '');
    }

    /* One menu, drawn in the page, anchored to the button that opened it. A menu rather
     * than three buttons in a cluster: the row stays readable and every action is in the
     * same place on every row. */
    var openMenu = null;

    function closeMenu() {
        if (openMenu && openMenu.parentNode) { openMenu.parentNode.removeChild(openMenu); }
        openMenu = null;
    }

    function showMenu(anchor, items) {
        closeMenu();
        var menu = node('div', { class: 'admin-menu', role: 'menu' });
        items.forEach(function (item) {
            if (!item) { return; }
            if (item.separator) {
                menu.appendChild(node('div', { class: 'admin-menu-sep' }));
                return;
            }
            var button = node('button', {
                type: 'button',
                role: 'menuitem',
                class: 'admin-menu-item' + (item.danger ? ' access-danger' : '') +
                    (item.disabled ? ' is-disabled' : ''),
                text: item.label
            });
            if (item.disabled) { button.disabled = true; }
            button.addEventListener('click', function () {
                closeMenu();
                item.run();
            });
            menu.appendChild(button);
        });
        document.body.appendChild(menu);
        var rect = anchor.getBoundingClientRect();
        var width = menu.offsetWidth || 220;
        var height = menu.offsetHeight || 200;
        var left = rect.right - width;
        if (left < 8) { left = 8; }
        if (left + width > window.innerWidth - 8) { left = window.innerWidth - width - 8; }
        var top = rect.bottom + 6;
        if (top + height > window.innerHeight - 8) { top = Math.max(8, rect.top - height - 6); }
        menu.style.left = Math.max(8, left) + 'px';
        menu.style.top = top + 'px';
        openMenu = menu;
        var first = menu.querySelector('button');
        if (first) { first.focus(); }
    }

    document.addEventListener('click', function (event) {
        if (openMenu && !openMenu.contains(event.target)) { closeMenu(); }
    }, true);
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') { closeMenu(); closeDialog(); }
    });

    // ---------------------------------------------------------------- the dialog
    /* A confirmation or a form, drawn in the page. window.confirm was the silent half of
     * this page's defect: a browser that suppresses the dialog returns false, and the
     * click then does nothing and says nothing. */
    var dialog = null;

    function closeDialog() {
        if (dialog && dialog.parentNode) { dialog.parentNode.removeChild(dialog); }
        dialog = null;
    }

    function openDialog(spec) {
        closeDialog();
        var errorLine = node('p', { class: 'admin-dialog-error', role: 'alert' });
        var body = node('div', { class: 'admin-dialog-body' });
        var inputs = {};

        (spec.fields || []).forEach(function (field) {
            var input;
            if (field.type === 'select') {
                input = node('select', { class: 'access-select' });
                (field.options || []).forEach(function (option) {
                    var item = node('option', { value: option.value, text: option.label });
                    if (option.value === field.value) { item.selected = true; }
                    input.appendChild(item);
                });
            } else {
                input = node('input', {
                    class: 'access-input',
                    type: field.type || 'text',
                    value: field.value == null ? '' : String(field.value),
                    placeholder: field.placeholder || '',
                    min: field.min || null,
                    step: field.step || null
                });
            }
            input.id = 'dialog-' + field.name;
            inputs[field.name] = input;
            body.appendChild(node('label', { class: 'admin-dialog-field', for: input.id }, [
                node('span', { text: field.label }),
                input,
                field.help ? node('span', { class: 'access-hint', text: field.help }) : null
            ]));
        });

        var submit = node('button', {
            type: 'submit',
            class: 'term-btn ' + (spec.danger ? 'access-danger' : 'access-primary'),
            text: spec.confirmLabel || 'Save'
        });
        var cancel = node('button', { type: 'button', class: 'term-btn', text: 'Cancel' });
        cancel.addEventListener('click', closeDialog);

        var form = node('form', { class: 'admin-dialog' }, [
            node('h3', { text: spec.title }),
            spec.intro ? node('p', { class: 'access-hint', text: spec.intro }) : null,
            body,
            errorLine,
            node('div', { class: 'admin-dialog-actions' }, [cancel, submit])
        ]);

        form.addEventListener('submit', function (event) {
            event.preventDefault();
            var values = {};
            Object.keys(inputs).forEach(function (name) { values[name] = inputs[name].value; });
            submit.disabled = true;
            submit.textContent = 'Working…';
            errorLine.textContent = '';
            Promise.resolve(spec.submit(values)).then(function (message) {
                closeDialog();
                if (message) { say(banner, message, 'good'); }
            }).catch(function (error) {
                submit.disabled = false;
                submit.textContent = spec.confirmLabel || 'Save';
                var message = error.message || statusSentence(error.status || 0);
                errorLine.textContent = message;
                if (spec.row) { rowState(spec.row, message, 'is-bad'); }
            });
        });

        var backdrop = node('div', { class: 'admin-modal-backdrop' }, [
            node('div', { class: 'admin-modal', role: 'dialog', 'aria-modal': 'true' }, [form])
        ]);
        backdrop.addEventListener('click', function (event) {
            if (event.target === backdrop) { closeDialog(); }
        });
        document.body.appendChild(backdrop);
        dialog = backdrop;
        var firstField = body.querySelector('input, select');
        if (firstField) { firstField.focus(); }
        else { submit.focus(); }
        return { close: closeDialog, error: errorLine };
    }

    /* The state an action shows on its own row. A click that produces no visible change
     * is the defect this page exists to remove, whatever the cause underneath. */
    function stateRowFor(row) {
        var next = row.nextSibling;
        if (next && next.classList && next.classList.contains('admin-state-row')) { return next; }
        var stateRow = node('tr', { class: 'admin-state-row' });
        stateRow.appendChild(node('td', {
            class: 'admin-state-cell',
            colspan: String(row.children.length || 6),
            role: 'status',
            'aria-live': 'polite'
        }));
        if (row.parentNode) { row.parentNode.insertBefore(stateRow, row.nextSibling); }
        return stateRow;
    }

    /* The row's own answer, as a full-width line under the row: pending, then the result
     * or the reason it failed. A message at the top of a long page is not feedback for a
     * button at the bottom of it. */
    function rowState(row, text, kind) {
        var stateRow = stateRowFor(row);
        var cell = stateRow.firstChild;
        cell.className = 'admin-state-cell ' + (kind || '');
        cell.textContent = text || '';
        stateRow.hidden = !text;
    }

    /* Rows are built, then put in the table, then given the answer they carry: the state
     * line has to be inserted after a row that already has a parent. */
    function addRow(container, built, id) {
        container.appendChild(built);
        var row = built.nodeType === 11 ? built.firstChild : built;
        if (id) { applyNotice(row, id); }
        return row;
    }

    function rowBusy(row, busy) {
        Array.prototype.forEach.call(row.querySelectorAll('button'), function (button) {
            button.disabled = busy;
        });
        row.classList.toggle('is-busy', busy);
    }

    // A result that has to survive the reload that follows it: the row is redrawn from
    // the server's answer, so the sentence about what just happened is kept by id and
    // written onto the fresh row.
    state.notices = {};

    function note(id, text, kind) { state.notices[id] = { text: text, kind: kind }; }

    function applyNotice(row, id) {
        var notice = state.notices[id];
        if (notice && row) { rowState(row, notice.text, notice.kind); }
    }

    /* A refusal is shown on the row it belongs to and, once, in the banner: two readers,
     * one of whom is looking at the row and one of whom is looking at the top of the page.
     * A 401 means the tab's secret is no longer the deployment's, so the page says that
     * and offers the way back in rather than leaving a screen that cannot act. */
    function handleError(error) {
        say(banner, error.message, 'bad');
        if (error.status === 401) {
            lock();
            say(loginMessage, 'The admin secret was refused - the deployment holds a different ' +
                'one now. Paste the current secret to unlock again. Nothing was changed by ' +
                'the last click.', 'bad');
        }
    }

    function load() {
        return Promise.all([
            api('/api/admin/requests'),
            api('/api/admin/callers'),
            api('/api/admin/session'),
            api('/api/admin/pilot')
        ]).then(function (results) {
            state.requests = results[0].requests || [];
            state.pending = results[0].pending || 0;
            state.callers = results[1].callers || [];
            state.session = results[2];
            state.pilot = results[3];
            state.plans = (state.session.plans && state.session.plans.plans) || [];
            state.defaultPlan = (state.session.plans && state.session.plans.default) || 'free';
            state.cache = { usage: null, runs: null, events: null, deletions: null,
                            ops: null };
            renderAll();
            return retryFailedAnnouncements(state.pilot);
        }).catch(function (error) {
            if (error.status === 401 || error.status === 503) {
                lock();
                say(loginMessage, error.message, 'bad');
                return;
            }
            say(banner, error.message, 'bad');
        });
    }

    function renderAll() {
        renderDecisions();
        renderRequests();
        renderPilot();
        renderCallers();
        renderOps();
        renderActivity();
    }

    // ---------------------------------------------------------------- decisions first
    function renderDecisions() {
        var counts = state.pilot.announcements || {};
        var pending = state.pending || 0;
        var notSent = (counts.pending || 0) + (counts.failed || 0);
        var failed = counts.failed || 0;
        setCount(el('attentionPending'), pending);
        setCount(el('attentionPilot'), notSent);
        setCount(el('attentionFailed'), failed);
        el('pendingLabel').textContent = plural(pending, 'access request waiting',
            'access requests waiting');
        el('pilotLabel').textContent = plural(notSent, 'pilot request not announced',
            'pilot requests not announced');
        el('failedLabel').textContent = plural(failed, 'announcement failed',
            'announcements failed');

        var notifier = state.pilot.notifier || {};
        var noteLine = el('attentionNote');
        if (!notifier.configured && notSent > 0) {
            // Only what is actually missing, named one by one: a variable that is set but
            // wrong is a different problem, and a list that names all three sends him to
            // the wrong place.
            var missing = notifier.missing || [];
            var named = missing.length > 1
                ? missing.slice(0, -1).join(', ') + ' and ' + missing[missing.length - 1]
                : (missing[0] || '');
            noteLine.textContent = 'Announcements cannot be sent: ' + named +
                (missing.length > 1 ? ' are not set.' : ' is not set.') +
                ' The requests are stored; nothing is lost.';
        } else {
            noteLine.textContent = '';
        }

        var anything = pending + notSent > 0;
        el('decisionHot').hidden = !anything;
        el('decisionQuiet').hidden = anything;
        if (!anything) {
            el('quietLine').textContent = state.callers.length +
                plural(state.callers.length, ' caller, ', ' callers, ') +
                state.callers.filter(function (row) { return row.status === 'active'; }).length +
                ' active · ' + state.pilot.total +
                plural(state.pilot.total, ' pilot request · ', ' pilot requests · ') +
                'nothing waiting';
        }
        // The quiet line already carries these numbers; printing them twice on one line
        // is the duplication this page is being rebuilt to remove.
        summaryLine.hidden = !anything;
        // Counts only: the session answer stopped naming the state store when the health
        // check stopped reporting it, and a page that prints "unknown" where a fact used
        // to be is worse than one that prints nothing.
        summaryLine.textContent = state.callers.length +
            plural(state.callers.length, ' caller · ', ' callers · ') + state.pilot.total +
            plural(state.pilot.total, ' pilot request', ' pilot requests');
    }

    // ---------------------------------------------------------------- requests
    function matches(text, needle) {
        return String(text || '').toLowerCase().indexOf(needle) !== -1;
    }

    function requestMatches(item) {
        var needle = state.view.reqSearch.trim().toLowerCase();
        if (!needle) { return true; }
        return matches(item.name, needle) || matches(item.email, needle) ||
            matches(item.use_case, needle);
    }

    function planSelect(current) {
        var select = document.createElement('select');
        select.className = 'access-select';
        select.setAttribute('data-field', 'plan');
        state.plans.forEach(function (plan) {
            var option = document.createElement('option');
            option.value = plan.id;
            option.textContent = plan.label;
            if (plan.id === current) { option.selected = true; }
            select.appendChild(option);
        });
        return select;
    }

    function actionButton(label, action, dataset, extraClass) {
        var button = node('button', {
            type: 'button',
            class: 'term-btn ' + (extraClass || ''),
            text: label,
            'data-action': action
        });
        Object.keys(dataset || {}).forEach(function (key) {
            button.setAttribute('data-' + key, dataset[key]);
        });
        return button;
    }

    function menuButton(dataset) {
        var button = node('button', {
            type: 'button',
            class: 'term-btn admin-menu-btn',
            text: '⋯',
            'aria-label': 'More actions for this row',
            'data-action': 'menu'
        });
        Object.keys(dataset || {}).forEach(function (key) {
            button.setAttribute('data-' + key, dataset[key]);
        });
        return button;
    }

    var REQUEST_LABELS = ['When', 'Applicant', 'Address', 'What they asked for', 'Status', 'Decision'];

    function renderRequests() {
        var waiting = state.requests.filter(function (item) { return item.status === 'pending'; });
        var decided = state.requests.filter(function (item) { return item.status !== 'pending'; });
        el('reqWaitingCount').textContent = String(waiting.length);
        el('reqDecidedCount').textContent = String(decided.length);
        el('reqWaiting').classList.toggle('is-on', state.view.reqMode === 'waiting');
        el('reqDecided').classList.toggle('is-on', state.view.reqMode === 'decided');
        el('reqWaiting').setAttribute('aria-pressed', state.view.reqMode === 'waiting' ? 'true' : 'false');
        el('reqDecided').setAttribute('aria-pressed', state.view.reqMode === 'decided' ? 'true' : 'false');
        el('requestsLastHead').textContent = state.view.reqMode === 'waiting' ? 'Decide' : 'Decision';

        var rows = (state.view.reqMode === 'waiting' ? waiting : decided).filter(requestMatches);
        requestsBody.innerHTML = '';
        if (!rows.length) {
            var empty = document.createElement('tr');
            var cell = textCell(empty, state.view.reqSearch
                ? 'No request matches that search.'
                : (state.view.reqMode === 'waiting'
                    ? 'No request is waiting for a decision.'
                    : 'Nothing has been decided yet.'), 'access-muted');
            cell.colSpan = 6;
            requestsBody.appendChild(empty);
            el('requestsNote').textContent = '';
            return;
        }
        el('requestsNote').textContent = state.view.reqMode === 'decided'
            ? 'Decided requests are kept for the record: approving issued the key once, and ' +
              'a rejection keeps the reason it was given.'
            : 'Approving creates the caller and shows its key once. A rejection needs a ' +
              'written reason: it is the only thing the record keeps about why.';
        rows.forEach(function (item) {
            addRow(requestsBody, state.view.reqMode === 'waiting'
                ? waitingRow(item) : decidedRow(item), item.id);
        });
    }

    function waitingRow(item) {
        var row = document.createElement('tr');
        row.setAttribute('data-request-id', item.id);
        var when = textCell(row, whenShort(item.created_at));
        when.title = item.created_at || '';
        textCell(row, item.name);
        textCell(row, item.email);
        var useCell = textCell(row, item.use_case, 'access-use-case');
        if (item.use_case) { useCell.title = item.use_case; }
        textCell(row, 'waiting', 'access-muted');

        var decide = document.createElement('td');
        var labelInput = node('input', {
            type: 'text', class: 'access-input', placeholder: 'label',
            value: (item.email || '').split('@')[0].toLowerCase()
                .replace(/[^a-z0-9._-]+/g, '-').slice(0, 40),
            'data-field': 'label', 'aria-label': 'Label for the new caller'
        });
        var reasonInput = node('input', {
            type: 'text', class: 'access-input',
            placeholder: 'reason (kept on the record when you reject)',
            'data-field': 'reason', 'aria-label': 'Reason for a rejection'
        });
        var pair = node('div', { class: 'access-decide-pair' }, [labelInput, planSelect(state.defaultPlan)]);
        var buttons = node('div', { class: 'access-decide-actions' }, [
            actionButton('Approve', 'approve', { id: item.id }, 'access-primary'),
            actionButton('Reject', 'reject', { id: item.id }),
            actionButton('Email again', 'request-notify', { id: item.id }),
            menuButton({ id: item.id, kind: 'request' })
        ]);
        decide.appendChild(node('div', { class: 'access-decide' }, [
            pair, reasonInput, buttons,
            node('div', { class: 'access-muted', text:
                'The key is shown once: only the hash is stored.' })
        ]));
        row.appendChild(decide);
        labelCells(row, REQUEST_LABELS);
        return row;
    }

    function decidedRow(item) {
        var row = document.createElement('tr');
        row.setAttribute('data-request-id', item.id);
        var when = textCell(row, whenShort(item.created_at));
        when.title = item.created_at || '';
        textCell(row, item.name);
        textCell(row, item.email);
        var useCell = textCell(row, item.use_case, 'access-use-case');
        if (item.use_case) { useCell.title = item.use_case; }
        textCell(row, item.status, item.status === 'approved' ? 'access-good' : 'access-bad');
        var decision = document.createElement('td');
        var line = item.decided_at ? whenShort(item.decided_at) : 'decided';
        decision.appendChild(node('div', { class: 'access-muted', text: line }));
        if (item.decided_note) {
            decision.appendChild(node('div', { class: 'admin-note', text: item.decided_note }));
        }
        decision.appendChild(node('div', { class: 'admin-row-actions' }, [
            actionButton('Email again', 'request-notify', { id: item.id }),
            menuButton({ id: item.id, kind: 'request' })
        ]));
        row.appendChild(decision);
        labelCells(row, REQUEST_LABELS);
        return row;
    }

    // ---------------------------------------------------------------- pilot requests
    var PILOT_LABELS = ['Received', 'Asking as', 'From', 'Build', 'Claim',
                        'Evidence they have', 'Right to test', 'Needed by', 'Announcement',
                        'Actions'];

    /* One request, its claims listed inside it. The count and the request's own state are the
     * first line, and each claim carries its own decision: a request with one claim rejected
     * and two accepted stays one row, because that is what it is. */
    function claimCell(item) {
        var cell = document.createElement('td');
        var claims = item.claims || [];
        var summary = document.createElement('span');
        var states = claims.map(function (claim) { return (claim || {}).status || 'requested'; });
        var decided = states.filter(function (state) { return state !== 'requested'; }).length;
        summary.textContent = claims.length + (claims.length === 1 ? ' claim' : ' claims') +
            (decided ? ' \u00b7 ' + (item.status || '').replace(/_/g, ' ') : '');
        cell.appendChild(summary);
        claims.forEach(function (claim, index) {
            var line = document.createElement('div');
            line.className = 'pilot-claim';
            var derived = (claim || {}).class || {};
            var text = document.createElement('span');
            text.className = 'access-muted';
            text.style.display = 'block';
            text.style.fontSize = '11px';
            text.textContent = 'C-' + (index + 1) + ' ' + (claim.sentence || '') +
                ' [' + (derived.value || 'UNKNOWN') + ']';
            line.appendChild(text);
            var select = document.createElement('select');
            select.className = 'access-select';
            ['requested', 'accepted', 'rejected'].forEach(function (state) {
                var option = document.createElement('option');
                option.value = state;
                option.textContent = state;
                if (((claim || {}).status || 'requested') === state) { option.selected = true; }
                select.appendChild(option);
            });
            select.addEventListener('change', function () {
                api('/api/admin/pilot/' + encodeURIComponent(item.case_id) + '/claim',
                    { method: 'POST', body: { index: index + 1, status: select.value } })
                    .then(function () {
                        say(banner, 'Claim ' + (index + 1) + ' of ' + item.case_id +
                            ' is ' + select.value + '.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
            });
            line.appendChild(select);
            cell.appendChild(line);
        });
        return cell;
    }

    function renderPilot() {
        var requests = state.pilot.requests || [];
        var counts = state.pilot.announcements || {};
        pilotBody.innerHTML = '';
        el('pilotSummary').textContent = requests.length
            ? requests.length + ' kept · ' + (counts.sent || 0) + ' announced · ' +
              (counts.failed || 0) + ' failed · ' + (counts.pending || 0) + ' pending'
            : '';
        if (!requests.length) {
            var empty = document.createElement('tr');
            var cell = textCell(empty, 'No pilot requests yet.', 'access-muted');
            cell.colSpan = PILOT_LABELS.length + 1;
            pilotBody.appendChild(empty);
            return;
        }
        requests.forEach(function (item) {
            var row = document.createElement('tr');
            row.setAttribute('data-case-id', item.case_id);
            var received = textCell(row, whenShort(item.submitted_at));
            received.title = item.submitted_at || '';
            /* Which of the three forms it came through, and the answers only that form asks.
               Read first, because it decides what the answer to this request has to cover. */
            var asking = item.organisation || {};
            var audience = document.createElement('td');
            var audienceWord = document.createElement('span');
            audienceWord.textContent = item.audience_label || 'Individual';
            audience.appendChild(audienceWord);
            var extras = [
                asking.name && item.audience !== 'individual' ? asking.name : '',
                asking.role,
                asking.readers ? 'reads: ' + asking.readers : '',
                asking.approver ? 'approves: ' + asking.approver : '',
                asking.billing ? 'billing: ' + asking.billing : '',
                asking.builds_label
            ].filter(Boolean);
            if (extras.length) {
                var extraLine = document.createElement('span');
                extraLine.className = 'access-muted';
                extraLine.style.display = 'block';
                extraLine.style.fontSize = '11px';
                extraLine.textContent = extras.join(' · ');
                audience.appendChild(extraLine);
            }
            row.appendChild(audience);
            var who = item.requester || {};
            textCell(row, [who.name, who.display_name || who.company, who.email]
                .filter(Boolean).join(' · '));
            textCell(row, item.package_name);
            row.appendChild(claimCell(item));
            textCell(row, (item.evidence_labels || []).join('; '));
            var authorisation = item.authorisation || {};
            textCell(row, (authorisation.claimed_label || '') + ' (' +
                (authorisation.basis || 'client_attested') + ', not checked)');
            textCell(row, item.needed_by);
            var notice = item.notification || {};
            var noticeText = notice.state === 'sent'
                ? 'sent'
                : (notice.state === 'failed'
                    ? 'failed (' + (notice.last_error || 'unknown') + ')'
                    : 'pending' + (notice.last_error ? ' (' + notice.last_error + ')' : ''));
            if (notice.attempts) { noticeText += ' · ' + notice.attempts + ' tries'; }
            textCell(row, noticeText, notice.state === 'sent' ? '' :
                (notice.state === 'failed' ? 'access-danger' : 'access-muted'));
            var actions = document.createElement('td');
            var cluster = node('div', { class: 'admin-row-actions' }, [
                menuButton({ case: item.case_id, kind: 'pilot', sent: notice.state === 'sent' })
            ]);
            actions.appendChild(cluster);
            row.appendChild(actions);
            labelCells(row, PILOT_LABELS);
            addRow(pilotBody, row, item.case_id);
        });
    }

    // ---------------------------------------------------------------- callers
    var CALLER_LABELS = ['Caller', 'Plan', 'Limits', 'Status', 'Last used', 'Actions'];

    function sortCallers(rows) {
        var sorted = rows.slice();
        var by = state.view.callerSort;
        sorted.sort(function (a, b) {
            if (by === 'label') { return String(a.label).localeCompare(String(b.label)); }
            if (by === 'used') {
                return String(b.last_used_at || '').localeCompare(String(a.last_used_at || ''));
            }
            if (by === 'status') {
                var rank = function (row) { return row.status === 'active' ? 0 : 1; };
                return rank(a) - rank(b) || String(a.label).localeCompare(String(b.label));
            }
            return String(b.created_at || '').localeCompare(String(a.created_at || ''));
        });
        return sorted;
    }

    function visibleCallers() {
        var needle = state.view.callerSearch.trim().toLowerCase();
        var rows = state.callers.filter(function (row) {
            if (!needle) { return true; }
            return matches(row.label, needle) || matches(row.plan, needle) ||
                matches(row.plan_label, needle) || matches(row.origin, needle) ||
                matches(row.account, needle) || matches(row.status, needle);
        });
        return sortCallers(rows);
    }

    /* What this key may spend, beside the plan that sets it. The numbers come from the
     * same answer the holder sees in /settings, so the operator and the holder cannot
     * be looking at two different ceilings. */
    function limitsNumbers(caller) {
        var numbers = [];
        if (caller.rate_limit_per_minute) {
            numbers.push(caller.rate_limit_per_minute + '/min');
        }
        if (caller.daily_quota) {
            numbers.push(caller.daily_quota + '/day');
        }
        if (caller.max_concurrency) {
            numbers.push(caller.max_concurrency === 1
                ? 'one at a time' : caller.max_concurrency + ' at a time');
        }
        var quota = caller.quota || null;
        if (quota) { numbers.push(quota.remaining + ' left'); }
        return numbers.join(' · ');
    }

    function limitsDetail(caller) {
        var parts = [];
        parts.push('Rate ' + (caller.rate_limit_per_minute || '?') + ' requests a minute');
        parts.push('daily quota ' + (caller.daily_quota || '?'));
        parts.push('at most ' + (caller.max_concurrency || '?') + ' at once.');
        if (caller.quota && caller.quota.resets_at) {
            parts.push('Today’s quota resets ' + whenShort(caller.quota.resets_at) + ' UTC.');
        }
        if (caller.limits_source === 'exception') {
            parts.push('These are a temporary exception, in force until ' +
                (caller.limits_expires_at ? dayOnly(caller.limits_expires_at) : 'an end date') +
                (caller.declared_reason ? ', declared because: ' + caller.declared_reason : '') + '.');
        } else if (caller.limits_source === 'declared') {
            parts.push('These are the numbers the key declares for itself.');
        } else {
            parts.push('These are the plan’s numbers.');
        }
        parts.push(caller.key_expires_at
            ? 'The key expires ' + dayOnly(caller.key_expires_at) + '.'
            : 'The key has no expiry.');
        parts.push('Origin: ' + (caller.origin || 'unknown') + '.');
        if (caller.account) { parts.push('Account: ' + caller.account + '.'); }
        if (caller.created_at) { parts.push('Created ' + whenShort(caller.created_at) + ' UTC.'); }
        return parts.join(' ');
    }

    function renderCallers() {
        var rows = visibleCallers();
        var page = state.view.callerPage;
        var size = state.view.callerPageSize;
        var pages = Math.max(1, Math.ceil(rows.length / size));
        if (page > pages) { page = pages; state.view.callerPage = page; }
        var start = (page - 1) * size;
        var shown = rows.slice(start, start + size);

        callersBody.innerHTML = '';
        el('callersCount').textContent = (rows.length === state.callers.length
            ? rows.length + ''
            : rows.length + ' of ' + state.callers.length) +
            plural(rows.length, ' key', ' keys');
        if (!shown.length) {
            var empty = document.createElement('tr');
            var cell = textCell(empty, state.view.callerSearch
                ? 'No caller matches that search.' : 'No callers yet.', 'access-muted');
            cell.colSpan = 6;
            callersBody.appendChild(empty);
        }
        shown.forEach(function (caller) {
            addRow(callersBody, callerRow(caller), caller.id);
        });
        renderPager(rows.length, page, pages, start, shown.length);
    }

    function renderPager(total, page, pages, start, count) {
        var pager = el('callerPager');
        pager.innerHTML = '';
        if (!total) { return; }
        pager.appendChild(node('span', {
            class: 'access-muted',
            text: (start + 1) + '–' + (start + count) + ' of ' + total
        }));
        var previous = node('button', {
            type: 'button', class: 'term-btn', text: 'Previous',
            'data-action': 'caller-page', 'data-page': String(page - 1)
        });
        previous.disabled = page <= 1;
        var next = node('button', {
            type: 'button', class: 'term-btn', text: 'Next',
            'data-action': 'caller-page', 'data-page': String(page + 1)
        });
        next.disabled = page >= pages;
        pager.appendChild(previous);
        pager.appendChild(node('span', { class: 'access-muted', text: 'page ' + page + ' of ' + pages }));
        pager.appendChild(next);
    }

    function callerRow(caller) {
        var row = document.createElement('tr');
        row.setAttribute('data-caller-id', caller.id);

        var who = document.createElement('td');
        who.appendChild(node('strong', { text: caller.label }));
        var subline = node('div', { class: 'access-muted', text:
            (caller.origin || 'unknown') + (caller.account ? ' · ' + caller.account : '') +
            (caller.created_at ? ' · since ' + dayOnly(caller.created_at) : '') });
        subline.title = 'caller id ' + caller.id;
        who.appendChild(subline);
        row.appendChild(who);

        textCell(row, caller.plan_label || caller.plan);

        var limits = document.createElement('td');
        limits.appendChild(node('div', { text: limitsNumbers(caller) || '—' }));
        var toggle = node('button', {
            type: 'button', class: 'admin-link', text: state.view.expanded[caller.id]
                ? 'Hide the full text' : 'Full text',
            'data-action': 'caller-expand', 'data-id': caller.id
        });
        limits.appendChild(toggle);
        row.appendChild(limits);

        textCell(row, caller.status === 'suspended' ? 'revoked' : caller.status,
            caller.status === 'active' ? 'access-good' : 'access-bad');
        var used = textCell(row, caller.last_used_at ? whenShort(caller.last_used_at) : 'never');
        if (caller.last_used_at) { used.title = caller.last_used_at; }

        var actions = document.createElement('td');
        actions.appendChild(node('div', { class: 'admin-row-actions' }, [menuButton({
            id: caller.id, kind: 'caller'
        })]));
        row.appendChild(actions);
        labelCells(row, CALLER_LABELS);

        if (state.view.expanded[caller.id]) {
            var detail = document.createElement('tr');
            detail.className = 'admin-detail-row';
            var cell = document.createElement('td');
            cell.colSpan = 6;
            cell.appendChild(node('p', { class: 'access-hint', text: limitsDetail(caller) }));
            detail.appendChild(cell);
            row.classList.add('is-expanded');
            var holder = document.createDocumentFragment();
            holder.appendChild(row);
            holder.appendChild(detail);
            return holder;
        }
        return row;
    }

    // ---------------------------------------------------------------- what a key has done
    var ACTION_LABELS = {
        caller_approved: 'key issued',
        plan_changed: 'plan changed',
        limits_declared: 'numbers written down',
        exception_granted: 'temporary limits declared',
        limits_cleared: 'temporary limits cleared',
        caller_suspended: 'key revoked',
        caller_reactivated: 'key reactivated',
        key_reissued: 'key re-issued',
        deleted: 'deleted'
    };

    function compact(value) {
        if (value === null || value === undefined || value === '') { return '—'; }
        if (typeof value === 'string') { return value; }
        if (typeof value === 'number' || typeof value === 'boolean') { return String(value); }
        var parts = [];
        Object.keys(value).forEach(function (key) {
            var item = value[key];
            if (item === null || item === undefined) { return; }
            if (typeof item === 'object') {
                parts.push(key + ': ' + Object.keys(item).map(function (inner) {
                    return inner + '=' + item[inner];
                }).join(', '));
            } else {
                parts.push(key + '=' + item);
            }
        });
        return parts.join(', ') || '—';
    }

    function setTab(name) {
        state.view.tab = name;
        Array.prototype.forEach.call(document.querySelectorAll('.admin-seg[data-tab]'),
            function (button) {
                var on = button.getAttribute('data-tab') === name;
                button.classList.toggle('is-on', on);
                button.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
        ['usage', 'runs', 'events', 'deletions'].forEach(function (tab) {
            el('tab' + tab.charAt(0).toUpperCase() + tab.slice(1)).hidden = tab !== name;
        });
        renderActivity();
    }

    function renderActivity() {
        var tab = state.view.tab;
        if (tab === 'usage') { renderUsage(); }
        if (tab === 'runs') { renderRuns(); }
        if (tab === 'events') { renderEvents(); }
        if (tab === 'deletions') { renderDeletions(); }
    }

    function loadTab(tab) {
        if (state.cache[tab]) { return Promise.resolve(state.cache[tab]); }
        var request;
        if (tab === 'usage') {
            request = api('/api/admin/usage?limit=200' + (state.view.usageLabel
                ? '&label=' + encodeURIComponent(state.view.usageLabel) : ''));
        } else if (tab === 'runs') {
            request = api('/api/admin/history' + (state.view.runProgram
                ? '?program=' + encodeURIComponent(state.view.runProgram) : ''));
        } else if (tab === 'ops') {
            request = api('/api/admin/ops');
        } else if (tab === 'events') {
            request = api('/api/admin/events?limit=200');
        } else {
            request = api('/api/admin/deletions');
        }
        // The ops panel is not one of the activity tabs, so it redraws itself rather than
        // the activity section.
        function redraw() {
            if (tab === 'ops') { renderOps(); } else { renderActivity(); }
        }
        return request.then(function (result) {
            state.cache[tab] = result;
            redraw();
            return result;
        }).catch(function (error) {
            handleError(error);
            state.cache[tab] = { error: error.message };
            redraw();
        });
    }

    function ensureTab(tab) {
        if (!state.cache[tab]) {
            var body = { usage: usageBody, runs: runsBody, events: eventsBody,
                         deletions: deletionsBody, ops: opsBody }[tab];
            if (body) {
                body.innerHTML = '';
                var loading = document.createElement('tr');
                var cell = textCell(loading, 'Reading…', 'access-muted');
                cell.colSpan = 6;
                body.appendChild(loading);
            }
            loadTab(tab);
        }
    }

    function renderUsage() {
        if (!state.cache.usage) { ensureTab('usage'); return; }
        var data = state.cache.usage;
        usageBody.innerHTML = '';
        if (data.error) {
            var failed = document.createElement('tr');
            var failedCell = textCell(failed, data.error, 'access-bad');
            failedCell.colSpan = 5;
            usageBody.appendChild(failed);
            return;
        }
        var entries = data.entries || [];
        var counts = data.counts || {};
        var byLabel = counts.by_label || {};
        var byOutcome = counts.by_outcome || {};
        var labelParts = Object.keys(byLabel).sort(function (a, b) {
            return byLabel[b] - byLabel[a];
        }).map(function (key) { return key + ' ' + byLabel[key]; });
        el('usageCounts').textContent = (counts.total || 0) +
            plural(counts.total || 0, ' call · ', ' calls · ') +
            Object.keys(byOutcome).map(function (key) {
                return byOutcome[key] + ' ' + key;
            }).join(', ') + (labelParts.length ? ' · ' + labelParts.join(', ') : '');
        el('usageNote').textContent = data.storage
            ? data.storage.entries_kept + ' of ' + data.storage.max_entries + ' entries kept' +
              (data.storage.dropped ? ', ' + data.storage.dropped + ' dropped when the record ' +
                'was full' : '') + '. Nothing here reads a caller’s result.'
            : '';

        var select = el('usageLabel');
        var current = state.view.usageLabel;
        select.innerHTML = '';
        select.appendChild(node('option', { value: '', text: 'Every key' }));
        state.callers.map(function (row) { return row.label; }).sort().forEach(function (label) {
            var option = node('option', { value: label, text: label });
            if (label === current) { option.selected = true; }
            select.appendChild(option);
        });

        if (!entries.length) {
            var empty = document.createElement('tr');
            var emptyCell = textCell(empty, current
                ? 'No call from this key is in the record.' : 'No calls recorded yet.',
                'access-muted');
            emptyCell.colSpan = 5;
            usageBody.appendChild(empty);
            return;
        }
        entries.forEach(function (entry) {
            var row = document.createElement('tr');
            var when = textCell(row, whenShort(entry.at));
            when.title = entry.at || '';
            textCell(row, entry.label || 'unknown');
            textCell(row, entry.tool || entry.route || '—');
            textCell(row, entry.target || '—');
            var outcome = entry.kind === 'refused'
                ? 'refused (' + (entry.http_status || 'no status') + ')'
                : (entry.verdict || 'ran');
            textCell(row, outcome, entry.kind === 'refused' ? 'access-bad' : 'access-good');
            labelCells(row, ['When', 'Key', 'Tool', 'Target', 'Outcome']);
            usageBody.appendChild(row);
        });
    }

    function renderRuns() {
        if (!state.cache.runs) { ensureTab('runs'); return; }
        var data = state.cache.runs;
        runsBody.innerHTML = '';
        if (data.error) {
            var failed = document.createElement('tr');
            var failedCell = textCell(failed, data.error, 'access-bad');
            failedCell.colSpan = 6;
            runsBody.appendChild(failed);
            return;
        }
        var runs = data.runs || [];
        el('runsNote').textContent = runs.length +
            plural(runs.length, ' run kept · ', ' runs kept · ') +
            (data.storage ? data.storage.runs_kept + ' of ' + data.storage.max_runs : '') +
            ' · ' + (data.scope || '');
        if (!runs.length) {
            var empty = document.createElement('tr');
            var emptyCell = textCell(empty, 'No run matches.', 'access-muted');
            emptyCell.colSpan = 6;
            runsBody.appendChild(empty);
            return;
        }
        runs.forEach(function (run) {
            var row = document.createElement('tr');
            row.className = 'admin-clickable';
            row.setAttribute('data-action', 'run-open');
            row.setAttribute('data-run-id', run.run_id);
            var when = textCell(row, whenShort(run.at));
            when.title = run.at || '';
            textCell(row, run.owner || 'unowned');
            textCell(row, run.program || '—');
            textCell(row, run.target || '—');
            textCell(row, run.verdict || '—');
            var counts = run.counts || {};
            textCell(row, counts.total === undefined ? '—'
                : counts.total + plural(counts.total, ' finding', ' findings'));
            labelCells(row, ['When', 'Key', 'Program', 'Target', 'Verdict', 'Findings']);
            runsBody.appendChild(row);
        });
    }

    function renderRunDetail() {
        var box = el('runDetail');
        var data = state.runDetail;
        box.innerHTML = '';
        if (!data) { box.hidden = true; return; }
        box.hidden = false;
        if (data.error) {
            box.appendChild(node('p', { class: 'access-bad', text: data.error }));
            return;
        }
        var run = data.run || {};
        var owner = data.owner || {};
        var counts = run.counts || {};
        box.appendChild(node('div', { class: 'admin-run-head' }, [
            node('h3', { text: 'Run ' + (run.run_id || '') }),
            node('button', { type: 'button', class: 'term-btn', text: 'Close',
                'data-action': 'run-close' })
        ]));
        box.appendChild(node('dl', { class: 'admin-facts' }, [
            node('dt', { text: 'When' }), node('dd', { text: (run.at || '') }),
            node('dt', { text: 'Key' }), node('dd', { text: owner.label || 'unowned' }),
            node('dt', { text: 'Route' }), node('dd', { text: run.route || '—' }),
            node('dt', { text: 'Program' }), node('dd', { text: run.program || '—' }),
            node('dt', { text: 'Target' }), node('dd', { text: run.target || '—' }),
            node('dt', { text: 'Verdict' }), node('dd', { text: run.verdict || '—' }),
            node('dt', { text: 'Findings' }),
            node('dd', { text: (counts.total === undefined ? '—' : counts.total + '') +
                (counts.population ? ' (' + counts.population + ')' : '') }),
            node('dt', { text: 'State' }), node('dd', { text: run.state || '—' })
        ]));
        var findings = run.findings || [];
        if (findings.length) {
            box.appendChild(node('ul', { class: 'admin-findings' }, findings.map(function (finding) {
                return node('li', { text: (finding.severity || 'info') + ': ' +
                    (finding.title || finding.kind || '') });
            })));
        }
        box.appendChild(node('details', { class: 'admin-raw' }, [
            node('summary', { text: 'The whole record' }),
            node('pre', { text: JSON.stringify(run, null, 2) })
        ]));
    }

    function renderEvents() {
        if (!state.cache.events) { ensureTab('events'); return; }
        var data = state.cache.events;
        eventsBody.innerHTML = '';
        if (data.error) {
            var failed = document.createElement('tr');
            var failedCell = textCell(failed, data.error, 'access-bad');
            failedCell.colSpan = 6;
            eventsBody.appendChild(failed);
            return;
        }
        var events = data.events || [];
        if (!events.length) {
            var empty = document.createElement('tr');
            var emptyCell = textCell(empty, 'No change has been recorded yet.', 'access-muted');
            emptyCell.colSpan = 6;
            eventsBody.appendChild(empty);
            return;
        }
        events.forEach(function (event) {
            var row = document.createElement('tr');
            var when = textCell(row, whenShort(event.at));
            when.title = event.at || '';
            textCell(row, event.caller || '—');
            textCell(row, ACTION_LABELS[event.action] || event.action);
            var before = textCell(row, compact(event.before), 'access-muted admin-compact');
            before.title = compact(event.before);
            var after = textCell(row, compact(event.after), 'admin-compact');
            after.title = compact(event.after);
            textCell(row, (event.reason || '') + (event.actor ? ' · ' + event.actor : ''),
                'access-muted');
            labelCells(row, ['When', 'Key', 'What changed', 'Before', 'After', 'Why']);
            eventsBody.appendChild(row);
        });
    }

    function renderDeletions() {
        if (!state.cache.deletions) { ensureTab('deletions'); return; }
        var data = state.cache.deletions;
        deletionsBody.innerHTML = '';
        if (data.error) {
            var failed = document.createElement('tr');
            var failedCell = textCell(failed, data.error, 'access-bad');
            failedCell.colSpan = 3;
            deletionsBody.appendChild(failed);
            return;
        }
        var deletions = data.deletions || [];
        if (!deletions.length) {
            var empty = document.createElement('tr');
            var emptyCell = textCell(empty, 'Nothing has been deleted.', 'access-muted');
            emptyCell.colSpan = 3;
            deletionsBody.appendChild(empty);
            return;
        }
        deletions.forEach(function (item) {
            var row = document.createElement('tr');
            var when = textCell(row, whenShort(item.at));
            when.title = item.at || '';
            textCell(row, item.actor || '—');
            textCell(row, item.object || '—');
            labelCells(row, ['When', 'Who', 'Object']);
            deletionsBody.appendChild(row);
        });
    }

    // ---------------------------------------------------------------- the key box
    var keyOnScreen = false;

    window.addEventListener('beforeunload', function (event) {
        if (!keyOnScreen) { return undefined; }
        // A key shown once and then lost to a reload is a caller nobody can use.
        event.preventDefault();
        event.returnValue = 'The key on this page cannot be shown again. Copy it before leaving.';
        return event.returnValue;
    });

    function showKey(caller, key, note) {
        keyOnScreen = true;
        keyBox.innerHTML = '';
        keyBox.hidden = false;
        keyBox.appendChild(node('strong', {
            text: 'Key for ' + caller.label + ' (' + caller.plan + ')'
        }));
        keyBox.appendChild(node('code', { class: 'access-key', text: key }));
        keyBox.appendChild(node('p', { class: 'access-hint', text: note }));
        keyBox.appendChild(node('button', {
            type: 'button', class: 'term-btn', text: 'Copy',
            on: { click: function () {
                if (navigator.clipboard) {
                    navigator.clipboard.writeText(key).then(function () {
                        say(banner, 'Key copied.', 'good');
                    });
                }
            } }
        }));
        keyBox.appendChild(node('button', {
            type: 'button', class: 'term-btn', text: 'Hide',
            on: { click: function () {
                keyOnScreen = false;
                keyBox.hidden = true;
                keyBox.innerHTML = '';
            } }
        }));
        keyBox.scrollIntoView({ block: 'nearest' });
    }

    // ---------------------------------------------------------------- request actions
    function approveRequest(row, id) {
        var label = row.querySelector('[data-field="label"]').value.trim();
        var plan = row.querySelector('[data-field="plan"]').value;
        rowBusy(row, true);
        rowState(row, 'Approving…', 'is-working');
        api('/api/admin/requests/' + encodeURIComponent(id) + '/approve', {
            method: 'POST', body: { label: label, plan: plan }
        }).then(function (result) {
            showKey(result.caller, result.key, result.note);
            note(result.caller.id, 'Approved just now. The key is at the top of the page: ' +
                'only the hash is stored, so copy it now.', 'is-good');
            say(banner, 'Approved ' + result.caller.label + '.', 'good');
            return load();
        }).catch(function (error) {
            rowBusy(row, false);
            rowState(row, error.message, 'is-bad');
            handleError(error);
        });
    }

    function rejectRequest(row, id) {
        var reason = row.querySelector('[data-field="reason"]').value.trim();
        if (!reason) {
            // A rejection with no reason is a decision the record cannot explain later,
            // which is the one thing this page exists to prevent.
            rowState(row, 'A rejection needs a written reason: it is the only thing the ' +
                'record keeps about why.', 'is-bad');
            row.querySelector('[data-field="reason"]').focus();
            return;
        }
        rowBusy(row, true);
        rowState(row, 'Rejecting…', 'is-working');
        api('/api/admin/requests/' + encodeURIComponent(id) + '/reject', {
            method: 'POST', body: { note: reason }
        }).then(function () {
            say(banner, 'Rejected, with the reason on the record.', 'good');
            return load();
        }).catch(function (error) {
            rowBusy(row, false);
            rowState(row, error.message, 'is-bad');
            handleError(error);
        });
    }

    function deleteRequest(id, label) {
        openDialog({
            title: 'Delete this request?',
            intro: label + ' — the name, the address and the use case go with it. A record ' +
                'stays that a deletion happened: when, who, and the kind of object.',
            confirmLabel: 'Delete the request',
            danger: true,
            submit: function () {
                return api('/api/admin/requests/' + encodeURIComponent(id), { method: 'DELETE' })
                    .then(function (result) {
                        say(banner, 'Request deleted. A record of the deletion is kept at ' +
                            whenShort(result.deletion.at) + ' UTC.', 'good');
                        return load();
                    });
            }
        });
    }

    // ---------------------------------------------------------------- caller actions
    function changePlan(caller) {
        openDialog({
            title: 'Move ' + caller.label + ' to another plan',
            intro: 'The plan sets the numbers unless the key declares its own or holds an ' +
                'exception. The change is in force on the next request, and written to the ' +
                'key’s record with what it replaced.',
            fields: [{
                name: 'plan', label: 'Plan', type: 'select', value: caller.plan,
                options: state.plans.map(function (plan) {
                    return { value: plan.id, label: plan.label + ' — ' +
                        plan.rate_limit_per_minute + '/min, ' + plan.daily_quota + '/day, ' +
                        plan.max_concurrency + ' at once' };
                })
            }],
            confirmLabel: 'Save the plan',
            row: callerRowElement(caller.id),
            submit: function (values) {
                return api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/plan', {
                    method: 'POST', body: { plan: values.plan }
                }).then(function (result) {
                    note(caller.id, 'Plan is now ' + (result.caller.plan_label || result.caller.plan) +
                        '.', 'is-good');
                    say(banner, result.caller.label + ' is now on ' +
                        (result.caller.plan_label || result.caller.plan) + '.', 'good');
                    return load();
                });
            }
        });
    }

    function temporaryLimits(caller) {
        var today = new Date().toISOString().slice(0, 10);
        openDialog({
            title: 'Temporary limits for ' + caller.label,
            intro: 'Three numbers, a reason and the day it stops applying. All five are ' +
                'required: an exception with an unset ceiling is the undefined limit it was ' +
                'meant to replace. The change is written to the key’s record.',
            fields: [
                { name: 'rate_limit_per_minute', label: 'Requests a minute', type: 'number',
                  min: '1', value: caller.rate_limit_per_minute || 60 },
                { name: 'daily_quota', label: 'Costly operations a day', type: 'number',
                  min: '1', value: caller.daily_quota || 500 },
                { name: 'max_concurrency', label: 'At most, at once', type: 'number',
                  min: '1', value: caller.max_concurrency || 2 },
                { name: 'reason', label: 'Why', type: 'text',
                  placeholder: 'a sentence a review can read in a month',
                  value: caller.declared_reason || '',
                  help: 'At least ten characters. It is kept with the numbers.' },
                { name: 'expires_at', label: 'Stops applying after', type: 'date',
                  value: caller.limits_expires_at || today, min: today,
                  help: 'At most ninety days ahead. Past this day the plan’s numbers return.' }
            ],
            confirmLabel: 'Declare the numbers',
            row: callerRowElement(caller.id),
            submit: function (values) {
                return api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/limits', {
                    method: 'POST', body: {
                        rate_limit_per_minute: Number(values.rate_limit_per_minute),
                        daily_quota: Number(values.daily_quota),
                        max_concurrency: Number(values.max_concurrency),
                        reason: values.reason,
                        expires_at: values.expires_at
                    }
                }).then(function (result) {
                    note(caller.id, 'Temporary limits declared until ' +
                        dayOnly(result.caller.limits_expires_at) + '.', 'is-good');
                    say(banner, caller.label + ' holds a temporary exception until ' +
                        dayOnly(result.caller.limits_expires_at) + '.', 'good');
                    return load();
                });
            }
        });
    }

    function clearLimits(caller) {
        openDialog({
            title: 'Withdraw the exception for ' + caller.label + '?',
            intro: 'The plan’s numbers are back in force on the next request. The withdrawal ' +
                'is written to the key’s record with the reason you give.',
            fields: [{ name: 'reason', label: 'Why', type: 'text',
                       placeholder: 'the exception was withdrawn' }],
            confirmLabel: 'Withdraw the exception',
            row: callerRowElement(caller.id),
            submit: function (values) {
                return api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/limits/clear', {
                    method: 'POST', body: { reason: values.reason }
                }).then(function (result) {
                    note(caller.id, 'The exception is withdrawn; the plan’s numbers apply.', 'is-good');
                    say(banner, caller.label + ' is back on the plan’s numbers.', 'good');
                    return load();
                });
            }
        });
    }

    function reissueKey(caller) {
        openDialog({
            title: 'Issue a new key for ' + caller.label + '?',
            intro: 'The old key stops working on its next request, and the new one is shown ' +
                'once: only the hash is stored.',
            confirmLabel: 'Issue the new key',
            row: callerRowElement(caller.id),
            submit: function () {
                return api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/reissue', {
                    method: 'POST'
                }).then(function (result) {
                    showKey(result.caller, result.key, result.note);
                    note(caller.id, 'A new key was issued just now and is at the top of the page.',
                        'is-good');
                    say(banner, result.caller.label + ' has a new key. The old one is refused.',
                        'good');
                    return load();
                });
            }
        });
    }

    function revokeCaller(caller) {
        openDialog({
            title: 'Revoke ' + caller.label + '?',
            intro: 'Its next request is refused. A revoked key is not reactivated from the ' +
                'committed key file; from here you can reactivate it or issue a new one.',
            confirmLabel: 'Revoke the key',
            row: callerRowElement(caller.id),
            danger: true,
            submit: function () {
                return api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/suspend', {
                    method: 'POST'
                }).then(function (result) {
                    note(caller.id, 'Revoked just now. Its next request is refused.', 'is-bad');
                    say(banner, result.caller.label + ' is revoked. Its next request is refused.',
                        'good');
                    return load();
                });
            }
        });
    }

    function reactivateCaller(caller) {
        openDialog({
            title: 'Reactivate ' + caller.label + '?',
            intro: 'The key it already holds is accepted again on its next request.',
            confirmLabel: 'Reactivate',
            row: callerRowElement(caller.id),
            submit: function () {
                return api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/reactivate', {
                    method: 'POST'
                }).then(function (result) {
                    note(caller.id, 'Active again.', 'is-good');
                    say(banner, result.caller.label + ' is active again.', 'good');
                    return load();
                });
            }
        });
    }

    function deleteCaller(caller) {
        openDialog({
            title: 'Delete ' + caller.label + '?',
            intro: 'The caller and its key go in the same save: there is no moment in which ' +
                'the record is gone and the key still resolves. A record stays that a deletion ' +
                'happened: when, who, and the kind of object.',
            confirmLabel: 'Delete the caller',
            row: callerRowElement(caller.id),
            danger: true,
            submit: function () {
                return api('/api/admin/callers/' + encodeURIComponent(caller.id), { method: 'DELETE' })
                    .then(function (result) {
                        say(banner, 'Caller deleted. A record of the deletion is kept at ' +
                            whenShort(result.deletion.at) + ' UTC.', 'good');
                        return load();
                    });
            }
        });
    }

    function callerMenu(caller, anchor) {
        var exception = caller.limits_source === 'exception';
        showMenu(anchor, [
            { label: 'Change plan…', run: function () { changePlan(caller); } },
            { label: 'Temporary limits…', run: function () { temporaryLimits(caller); } },
            { label: 'Clear limits', disabled: !exception,
              run: function () { clearLimits(caller); } },
            { separator: true },
            { label: 'Re-issue key', run: function () { reissueKey(caller); } },
            caller.status === 'active'
                ? { label: 'Revoke', danger: true, run: function () { revokeCaller(caller); } }
                : { label: 'Reactivate', run: function () { reactivateCaller(caller); } },
            { separator: true },
            { label: 'Delete caller…', danger: true, run: function () { deleteCaller(caller); } }
        ]);
    }

    // ---------------------------------------------------------------- pilot actions
    /* One request's email announcement, tried again. The request is not touched: only the
     * announcement's state moves, and the row says which of the two happened. */
    function retryRequestEmail(id, row) {
        if (row) {
            rowBusy(row, true);
            rowState(row, 'Sending the email\u2026', 'is-working');
        }
        return api('/api/admin/requests/' + encodeURIComponent(id) + '/notify', { method: 'POST' })
            .then(function (result) {
                var notice = result.notification || {};
                var text = notice.state === 'sent'
                    ? 'Email sent to ' + (notice.destination || 'the saved address') + '.'
                    : 'The email failed: ' + (notice.last_error || 'no reason given');
                if (row) {
                    rowBusy(row, false);
                    rowState(row, text, notice.state === 'sent' ? 'is-good' : 'is-bad');
                }
                say(banner, text, notice.state === 'sent' ? 'good' : 'bad');
                return load();
            }).catch(function (error) {
                if (row) {
                    rowBusy(row, false);
                    rowState(row, error.message, 'is-bad');
                }
                handleError(error);
            });
    }

    /* Invitations: mint, resend, revoke, and say which state each one is in. */
    function renderInvitations() {
        var body = el('inviteTable').querySelector('tbody');
        var rows = state.invitations || [];
        body.innerHTML = '';
        el('inviteSummary').textContent = rows.length
            ? rows.length + (rows.length === 1 ? ' invitation' : ' invitations')
            : 'none yet';
        if (!rows.length) {
            var empty = document.createElement('tr');
            var cell = textCell(empty, 'No invitation has been sent yet.', 'access-muted');
            cell.colSpan = 6;
            body.appendChild(empty);
            return;
        }
        rows.forEach(function (item) {
            var row = document.createElement('tr');
            row.setAttribute('data-invitation-id', item.id);
            var when = textCell(row, whenShort(item.created_at));
            when.title = item.created_at || '';
            var address = textCell(row, item.email);
            address.title = item.email || '';
            /* The reason is required when the invitation is minted, so it is shown here
             * rather than hidden in a tooltip: it is the record of why this person. */
            var why = textCell(row, item.reason || '', item.reason ? '' : 'access-muted');
            why.title = (item.reason || 'no reason recorded') +
                (item.invited_by ? ' - invited by ' + item.invited_by : '');
            var expires = textCell(row, whenShort(item.expires_at));
            expires.title = item.expires_at || '';
            /* Expired and failed are things that went wrong; revoked is something the owner
             * did on purpose, so it reads as a plain state, not an alarm. */
            var bad = ['expired', 'failed'].indexOf(item.state) >= 0;
            textCell(row, item.state, bad ? 'access-bad' : 'access-muted');
            var live = ['pending', 'sent', 'failed'].indexOf(item.state) >= 0;
            var buttons = [];
            if (live) {
                buttons.push(actionButton('Send again', 'invite-resend', { id: item.id }));
                buttons.push(actionButton('Revoke', 'invite-revoke', { id: item.id }));
            }
            var actions = document.createElement('td');
            if (buttons.length) {
                actions.appendChild(node('div', { class: 'admin-row-actions' }, buttons));
            }
            row.appendChild(actions);
            /* A row with nothing to do gets no heading over an empty cell. */
            labelCells(row, ['When', 'Address', 'Why', 'Expires', 'State',
                             buttons.length ? 'Actions' : '']);
            body.appendChild(row);
        });
    }

    function loadInvitations() {
        return api('/api/admin/invitations').then(function (result) {
            state.invitations = result.invitations || [];
            renderInvitations();
            el('inviteNote').textContent = 'A link works once and expires after ' +
                result.expiry_days + ' days; redemption is limited to ' +
                result.redeem_per_minute + ' attempts a minute per address.';
        }).catch(function (error) {
            el('inviteNote').textContent = error.message;
        });
    }

    function sendInvitation() {
        var address = (el('inviteEmail').value || '').trim();
        var name = (el('inviteName').value || '').trim();
        var reason = (el('inviteReason').value || '').trim();
        return api('/api/admin/invitations/send',
                   { method: 'POST', body: { email: address, name: name, reason: reason } })
            .then(function (result) {
                var sent = (result.email || {}).state === 'sent';
                say(banner, sent ? 'Invitation sent to ' + result.invitation.email + '.'
                    : 'The invitation was created but the email failed: ' +
                      ((result.email || {}).last_error || 'no reason given'),
                    sent ? 'good' : 'bad');
                el('inviteEmail').value = '';
                el('inviteName').value = '';
                el('inviteReason').value = '';
                return loadInvitations();
            }).catch(function (error) {
                el('inviteNote').textContent = error.message;
                handleError(error);
            });
    }

    function resendInvitation(id, row) {
        if (row) { rowBusy(row, true); rowState(row, 'Sending\u2026', 'is-working'); }
        return api('/api/admin/invitations/' + encodeURIComponent(id) + '/resend', { method: 'POST' })
            .then(function (result) {
                var sent = (result.email || {}).state === 'sent';
                var text = sent ? 'A new link was sent; the old one no longer works.'
                    : 'The email failed: ' + ((result.email || {}).last_error || 'no reason given');
                if (row) { rowBusy(row, false); rowState(row, text, sent ? 'is-good' : 'is-bad'); }
                say(banner, text, sent ? 'good' : 'bad');
                return loadInvitations();
            }).catch(function (error) {
                if (row) { rowBusy(row, false); rowState(row, error.message, 'is-bad'); }
                handleError(error);
            });
    }

    function revokeInvitation(id, row) {
        if (row) { rowBusy(row, true); rowState(row, 'Withdrawing\u2026', 'is-working'); }
        return api('/api/admin/invitations/' + encodeURIComponent(id) + '/revoke', { method: 'POST' })
            .then(function (result) {
                var text = 'Invitation ' + result.invitation.state + '.';
                if (row) { rowBusy(row, false); rowState(row, text, 'is-good'); }
                say(banner, text, 'good');
                return loadInvitations();
            }).catch(function (error) {
                if (row) { rowBusy(row, false); rowState(row, error.message, 'is-bad'); }
                handleError(error);
            });
    }

    /* Where the announcements go, and whether they could go at all. The credential is
     * reported as configured or not, never as a value. */
    function loadNotifyEmail() {
        var out = el('notifyEmailOut');
        if (!out) { return; }
        return api('/api/admin/access-notification').then(function (result) {
            var input = el('notifyEmail');
            if (input && !input.value) { input.value = result.destination; }
            var line = 'going to ' + result.destination + ' (' + result.source + ')';
            var how = { smtp: 'sending over SMTP as ' + result.sender,
                        resend: 'sending through Resend as ' + result.sender,
                        none: '' }[result.transport] || '';
            if (how) { line += ' - ' + how; }
            if (!result.credential_configured) {
                line += ' - no sending credential: set SMTP_USER and SMTP_PASS, or ' +
                    result.credential_variable;
                out.className = 'access-danger';
            } else if (!result.admin_url_configured) {
                line += ' - the /admin link is not set, so nothing can be sent';
                out.className = 'access-danger';
            } else if (result.conflict) {
                line += ' - ' + result.variable + ' is set in the deployment and wins';
                out.className = 'access-danger';
            } else {
                out.className = 'access-muted';
            }
            /* An app password dies when the Google account's password changes, and the
             * failure looks like a bug. Say it where the failure will be read. */
            if (result.app_password_note) {
                line += '. ' + result.app_password_note;
            }
            out.textContent = line;
            var postal = el('notifyPostal');
            if (postal && !postal.value) { postal.value = result.postal_address || ''; }
            var invites = el('inviteCaps');
            if (invites && result.sends_limit) {
                invites.textContent = 'Invitations sent in the last 24 hours: ' +
                    result.sends_today + ' of ' + result.sends_limit +
                    '. Addresses that asked not to be invited: ' + result.suppressed +
                    '. ' + (result.postal_address
                        ? 'The postal address on every invitation is: ' + result.postal_address
                        : 'No postal address is set, so invitations cannot be sent: set ' +
                          result.postal_variable + ' or save one above.');
            }
        }).catch(function (error) {
            out.textContent = error.message;
            out.className = 'access-danger';
        });
    }

    function saveNotifyEmail() {
        var out = el('notifyEmailOut');
        var address = (el('notifyEmail').value || '').trim();
        var postal = (el('notifyPostal').value || '').trim();
        return api('/api/admin/access-notification/save',
                   { method: 'POST', body: { email: address, postal_address: postal } })
            .then(function (result) {
                say(banner, 'Announcements will go to ' + result.destination + '.', 'good');
                if (out) {
                    out.textContent = 'going to ' + result.destination + ' (' + result.source + ')';
                    out.className = 'access-muted';
                }
                return loadNotifyEmail();
            }).catch(function (error) {
                if (out) {
                    out.textContent = error.message;
                    out.className = 'access-danger';
                }
                handleError(error);
            });
    }

    function retryAnnouncement(caseId, row) {
        if (row) {
            rowBusy(row, true);
            rowState(row, 'Sending the announcement…', 'is-working');
        }
        return api('/api/admin/pilot/' + encodeURIComponent(caseId) + '/notify', { method: 'POST' })
            .then(function (result) {
                var notice = result.notification || {};
                var text = notice.state === 'sent'
                    ? 'Announcement sent.'
                    : 'The announcement failed: ' + (notice.last_error || 'no reason given');
                note(caseId, text, notice.state === 'sent' ? 'is-good' : 'is-bad');
                if (row) {
                    rowBusy(row, false);
                    rowState(row, text, notice.state === 'sent' ? 'is-good' : 'is-bad');
                }
                say(banner, text, notice.state === 'sent' ? 'good' : 'bad');
                return load();
            }).catch(function (error) {
                if (row) {
                    rowBusy(row, false);
                    rowState(row, error.message, 'is-bad');
                }
                handleError(error);
            });
    }

    /* A failed announcement is a request the owner may never hear about. One attempt per
     * failed row per page load, and only when a notifier is actually configured: a retry
     * that fails on the same missing variable adds a try to the record and tells nobody
     * anything, which is noise rather than an attempt. */
    var retriedThisLoad = false;

    function retryFailedAnnouncements(pilot) {
        if (retriedThisLoad) { return Promise.resolve(false); }
        var notifier = (pilot || {}).notifier || {};
        if (!notifier.configured) { return Promise.resolve(false); }
        var failed = ((pilot || {}).requests || []).filter(function (item) {
            return (item.notification || {}).state === 'failed';
        });
        if (!failed.length) { return Promise.resolve(false); }
        retriedThisLoad = true;
        return Promise.all(failed.map(function (item) {
            return api('/api/admin/pilot/' + encodeURIComponent(item.case_id) + '/notify',
                { method: 'POST' }).catch(function () { return null; });
        })).then(function () {
            return load().then(function () { return true; });
        });
    }

    function copyAnswer(caseId, row) {
        rowState(row, 'Building the answer…', 'is-working');
        api('/api/admin/pilot/' + encodeURIComponent(caseId) + '/answer').then(function (result) {
            var write = navigator.clipboard
                ? navigator.clipboard.writeText(result.answer)
                : Promise.reject(new Error('no clipboard in this browser'));
            return write.then(function () {
                rowState(row, 'The answer is on the clipboard.', 'is-good');
            }).catch(function () {
                openDialog({
                    title: 'The answer for ' + caseId,
                    intro: 'This browser would not put it on the clipboard. Select and copy it here.',
                    fields: [],
                    confirmLabel: 'Close',
                    submit: function () { return Promise.resolve(''); }
                });
                var body = document.querySelector('.admin-dialog-body');
                if (body) {
                    body.appendChild(node('pre', { class: 'admin-raw-block', text: result.answer }));
                }
                rowState(row, 'The answer is on screen, ready to copy.', 'is-working');
            });
        }).catch(function (error) {
            rowState(row, error.message, 'is-bad');
            handleError(error);
        });
    }

    function deletePilot(caseId) {
        openDialog({
            title: 'Delete pilot request ' + caseId + '?',
            intro: 'Exactly this request goes. A record of the deletion stays: when, who, and ' +
                'the kind of object.',
            confirmLabel: 'Delete the request',
            danger: true,
            submit: function () {
                return api('/api/admin/pilot/' + encodeURIComponent(caseId), { method: 'DELETE' })
                    .then(function (result) {
                        say(banner, result.deleted + ' deleted, ' + result.remaining + ' left.',
                            'good');
                        return load();
                    });
            }
        });
    }

    function readTelegramChat() {
        var out = el('telegramChatOut');
        api('/api/admin/pilot/telegram-chat-id').then(function (result) {
            // The one line that may carry the id: what it read, and which source an
            // announcement will actually use.
            var line = 'chat id: ' + result.chat_id;
            if (!result.stored) {
                line += ' - read, but this store could not keep it; put it in ' + result.variable;
                out.className = 'access-danger';
            } else if (result.conflict) {
                line += ' - stored, but ' + result.variable + ' is set in the deployment to a ' +
                    'different id, and that one wins. Remove it there to use this one.';
                out.className = 'access-danger';
            } else if (result.chat_source === 'environment') {
                line += ' - stored; ' + result.variable + ' is already set to this id.';
                out.className = 'access-muted';
            } else {
                line += ' - stored. Announcements will use it; no redeploy needed.';
                out.className = 'access-muted';
            }
            out.textContent = line;
            return load();
        }).catch(function (error) {
            out.textContent = error.message;
            out.className = 'access-danger';
            handleError(error);
        });
    }

    // ---------------------------------------------------------------- activity actions
    function openRun(runId) {
        state.runDetail = null;
        var box = el('runDetail');
        box.hidden = false;
        box.innerHTML = '';
        box.appendChild(node('p', { class: 'access-muted', text: 'Reading the run…' }));
        api('/api/admin/history/run/' + encodeURIComponent(runId)).then(function (result) {
            state.runDetail = result;
            renderRunDetail();
        }).catch(function (error) {
            state.runDetail = { error: error.message };
            renderRunDetail();
            handleError(error);
        });
    }

    function claimRuns() {
        openDialog({
            title: 'Give the unowned runs to a caller',
            intro: 'Runs kept before the record carried an owner belong to nobody. Naming a ' +
                'caller here hands them back, once. It says how many runs it moved.',
            fields: [{ name: 'label', label: 'Caller label', type: 'text',
                       placeholder: 'the label the runs should belong to' }],
            confirmLabel: 'Give them to this caller',
            submit: function (values) {
                return api('/api/admin/history/claim', {
                    method: 'POST', body: { label: values.label.trim() }
                }).then(function (result) {
                    // The record's own sentence: it says how many moved, or that nothing did.
                    say(banner, result.sentence || ('Claimed the unowned runs for ' +
                        values.label + '.'), 'good');
                    state.cache.runs = null;
                    renderRuns();
                    return '';
                });
            }
        });
    }

    /* An artefact recorded before ownership existed belongs to no caller: the admin
     * view reads it and a caller does not. This is where the admin says whose it is.
     * Only artefacts with no owner move, and the record keeps who did it, when, and
     * to whom, so the assignment can be looked up afterwards. */
    function claimArtefacts() {
        openDialog({
            title: 'Give the ownerless artefacts to a caller',
            intro: 'Artefacts recorded before the record carried an owner belong to nobody. ' +
                'Naming a caller here hands them back, once. An artefact that already has an ' +
                'owner is not moved, and the assignment is kept with who did it and when.',
            fields: [{ name: 'label', label: 'Caller label', type: 'text',
                       placeholder: 'the label the artefacts should belong to' }],
            confirmLabel: 'Give them to this caller',
            submit: function (values) {
                return api('/api/admin/artefacts/claim', {
                    method: 'POST', body: { label: values.label.trim() }
                }).then(function (result) {
                    var moved = result.artefacts_claimed || 0;
                    var to = (result.owner || {}).label || values.label;
                    say(banner, moved
                        ? 'Moved ' + moved + ' artefact' + (moved === 1 ? '' : 's') + ' to ' + to +
                          ', recorded at ' + ((result.assignment || {}).at || 'this moment') + '.'
                        : 'Nothing to move: every recorded artefact already has an owner.', 'good');
                    return '';
                });
            }
        });
    }

    function migrateLimits() {
        var out = el('migrateOut');
        out.textContent = 'Running…';
        api('/api/admin/limits/migrate', { method: 'POST' }).then(function (result) {
            var changed = result.changed || result.converted || [];
            out.textContent = changed.length
                ? 'Converted ' + changed.length + ' key' + (changed.length === 1 ? '' : 's') +
                  ': ' + changed.map(function (item) {
                      return (item.label || item.caller || '') + ' ' +
                          compact(item.before) + ' → ' + compact(item.after);
                  }).join('; ')
                : 'Nothing to convert: every key already carries explicit numbers.';
            state.cache.events = null;
            state.cache.deletions = null;
            say(banner, 'The migration ran.', 'good');
            load();
        }).catch(function (error) {
            out.textContent = error.message;
            handleError(error);
        });
    }

    // ---------------------------------------------------------------- one listener per table
    function closestAction(target) {
        while (target && target !== document.body) {
            if (target.getAttribute && target.getAttribute('data-action')) { return target; }
            target = target.parentNode;
        }
        return null;
    }

    function callerRowElement(id) {
        return document.querySelector('tr[data-caller-id="' + id + '"]');
    }

    function callerById(id) {
        for (var index = 0; index < state.callers.length; index += 1) {
            if (state.callers[index].id === id) { return state.callers[index]; }
        }
        return null;
    }

    function requestById(id) {
        for (var index = 0; index < state.requests.length; index += 1) {
            if (state.requests[index].id === id) { return state.requests[index]; }
        }
        return null;
    }

    /* Delegated: the listener lives on the table body, which is never replaced, so a row
     * drawn after a refresh is live without anything having to re-bind it. */
    document.addEventListener('click', function (event) {
        var target = closestAction(event.target);
        if (!target) { return; }
        var action = target.getAttribute('data-action');
        var row = target.closest ? target.closest('tr') : null;

        if (action === 'approve') { approveRequest(row, target.getAttribute('data-id')); }
        else if (action === 'reject') { rejectRequest(row, target.getAttribute('data-id')); }
        else if (action === 'caller-expand') {
            var id = target.getAttribute('data-id');
            state.view.expanded[id] = !state.view.expanded[id];
            renderCallers();
        } else if (action === 'caller-page') {
            state.view.callerPage = Number(target.getAttribute('data-page')) || 1;
            renderCallers();
        } else if (action === 'invite-resend') {
            resendInvitation(target.getAttribute('data-id'), row);
        } else if (action === 'invite-revoke') {
            revokeInvitation(target.getAttribute('data-id'), row);
        } else if (action === 'request-notify') {
            retryRequestEmail(target.getAttribute('data-id'), row);
        } else if (action === 'pilot-notify') {
            retryAnnouncement(target.getAttribute('data-case'), row);
        } else if (action === 'pilot-answer') {
            copyAnswer(target.getAttribute('data-case'), row);
        } else if (action === 'run-open') {
            openRun(target.getAttribute('data-run-id'));
        } else if (action === 'run-close') {
            state.runDetail = null;
            renderRunDetail();
        } else if (action === 'menu') {
            var kind = target.getAttribute('data-kind');
            if (kind === 'caller') {
                var caller = callerById(target.getAttribute('data-id'));
                if (caller) { callerMenu(caller, target); }
            } else if (kind === 'request') {
                var request = requestById(target.getAttribute('data-id'));
                if (request) {
                    showMenu(target, [
                        { label: 'Delete this request…', danger: true, run: function () {
                            deleteRequest(request.id, request.name || request.email || '');
                        } }
                    ]);
                }
            } else if (kind === 'ops') {
                var opsLabel = target.getAttribute('data-label');
                var assigned = target.getAttribute('data-assigned') === 'true';
                showMenu(target, [
                    { label: 'Assign to a set\u2026', run: function () {
                        assignSet(opsLabel, null);
                    } },
                    { label: 'Runs nothing', danger: true, disabled: !assigned,
                      run: function () { runsNothing(opsLabel); } }
                ]);
            } else if (kind === 'opsset') {
                var setName = target.getAttribute('data-name');
                var setEntry = ((state.cache.ops || {}).sets || []).filter(function (row) {
                    return row.name === setName;
                })[0];
                if (setEntry) {
                    showMenu(target, [{ label: 'Edit the tools\u2026', run: function () {
                        editSet(setEntry);
                    } }]);
                }
            } else if (kind === 'pilot') {
                var caseId = target.getAttribute('data-case');
                var sent = target.getAttribute('data-sent') === 'true';
                showMenu(target, [
                    { label: 'Retry the announcement', disabled: sent,
                      run: function () { retryAnnouncement(caseId, row); } },
                    { label: 'Copy the answer',
                      run: function () { copyAnswer(caseId, row); } },
                    { separator: true },
                    { label: 'Delete this request…', danger: true,
                      run: function () { deletePilot(caseId); } }
                ]);
            }
        }
    });


    // ---------------------------------------------------------------- what a key may run
    /* Assignment only. A key's numbers are set on its row under Callers, and this section
     * deliberately does not repeat them: two places to set the same ceiling is how the two
     * drift apart. The broken "Limits" button that used to sit on the ops row is not
     * carried over, for the same reason. */
    function renderOps() {
        if (!state.cache.ops) { ensureTab('ops'); return; }
        var data = state.cache.ops;
        opsBody.innerHTML = '';
        if (data.error) {
            var failed = document.createElement('tr');
            var failedCell = textCell(failed, data.error, 'access-bad');
            failedCell.colSpan = 4;
            opsBody.appendChild(failed);
            return;
        }
        var sets = data.sets || [];
        var inventory = data.inventory || [];
        var unassigned = data.unassigned || [];
        opsLine.textContent = sets.map(function (entry) {
            return entry.name + ' (' + entry.tools +
                plural(entry.tools, ' tool)', ' tools)');
        }).join(' \u00b7 ') + ' \u00b7 ' + (data.tools_known || 0) + ' tools in the registry \u00b7 ' +
            unassigned.length + plural(unassigned.length, ' key with no set',
                ' keys with no set');

        if (!inventory.length) {
            var empty = document.createElement('tr');
            var emptyCell = textCell(empty, 'No key is known yet.', 'access-muted');
            emptyCell.colSpan = 4;
            opsBody.appendChild(empty);
        }
        inventory.forEach(function (row) {
            var tr = document.createElement('tr');
            tr.setAttribute('data-ops-label', row.key_label);
            textCell(tr, row.key_label);
            textCell(tr, row.set || 'none', row.assigned ? '' : 'access-bad');
            textCell(tr, row.assigned ? String(row.tools) : '\u2014');
            var actions = document.createElement('td');
            actions.appendChild(node('div', { class: 'admin-row-actions' }, [
                menuButton({ label: row.key_label, kind: 'ops', assigned: row.assigned })
            ]));
            tr.appendChild(actions);
            labelCells(tr, ['Key', 'Set', 'Tools', 'Actions']);
            addRow(opsBody, tr, 'ops:' + row.key_label);
        });

        opsSetsBody.innerHTML = '';
        if (!sets.length) {
            var noSets = document.createElement('tr');
            var noSetsCell = textCell(noSets, 'No set is defined.', 'access-muted');
            noSetsCell.colSpan = 4;
            opsSetsBody.appendChild(noSets);
        }
        sets.forEach(function (entry) {
            var tr = document.createElement('tr');
            tr.setAttribute('data-set-name', entry.name);
            textCell(tr, entry.name);
            textCell(tr, entry.tools + plural(entry.tools, ' tool', ' tools'));
            textCell(tr, entry.review_by || 'no review date');
            var actions = document.createElement('td');
            actions.appendChild(node('div', { class: 'admin-row-actions' }, [
                menuButton({ name: entry.name, kind: 'opsset' })
            ]));
            tr.appendChild(actions);
            labelCells(tr, ['Set', 'Tools', 'Review by', 'Actions']);
            opsSetsBody.appendChild(tr);
        });

        opsLog.innerHTML = '';
        var entries = (data.log || []).slice().reverse().slice(0, 12);
        if (!entries.length) {
            opsLog.appendChild(node('li', { class: 'access-muted', text: 'No change recorded yet.' }));
        }
        entries.forEach(function (entry) {
            var detail = entry.detail || {};
            var what = detail.to === undefined ? '' : (detail.from || 'none') + ' \u2192 ' + detail.to;
            if (detail.tools !== undefined) {
                what = (detail.tools || []).length + ' tools';
            }
            opsLog.appendChild(node('li', { text:
                whenShort(entry.at) + ' \u00b7 ' + entry.actor + ' \u00b7 ' + entry.action + ' \u00b7 ' +
                (entry.subject || '') + (what ? ' \u00b7 ' + what : '') }));
        });
    }

    function opsRowElement(label) {
        return document.querySelector('tr[data-ops-label="' + label + '"]');
    }

    function assignSet(label, current) {
        var data = state.cache.ops || {};
        var options = (data.sets || []).map(function (entry) {
            return { value: entry.name, label: entry.name + ' \u2014 ' +
                entry.tools + plural(entry.tools, ' tool', ' tools') };
        });
        if (!options.length) {
            say(banner, 'No set is defined, so there is nothing to assign.', 'bad');
            return;
        }
        openDialog({
            title: 'Put ' + label + ' on a set',
            intro: 'A key runs only the tools its set names. The change is recorded with who ' +
                'made it. The key\'s numbers are set on its row under Callers, not here.',
            fields: [{ name: 'set', label: 'Set', type: 'select', value: current || options[0].value,
                       options: options }],
            confirmLabel: 'Assign',
            row: opsRowElement(label),
            submit: function (values) {
                return api('/api/admin/ops/assign', {
                    method: 'POST', body: { label: label, set: values.set }
                }).then(function () {
                    note('ops:' + label, 'Now on ' + values.set + '.', 'is-good');
                    say(banner, label + ' is on ' + values.set + '.', 'good');
                    state.cache.ops = null;
                    return load();
                });
            }
        });
    }

    function runsNothing(label) {
        openDialog({
            title: 'Take ' + label + ' off its set?',
            intro: 'The key stays valid and runs nothing: every tool refuses until it is ' +
                'assigned a set again. The change is recorded with who made it.',
            confirmLabel: 'Runs nothing',
            danger: true,
            row: opsRowElement(label),
            submit: function () {
                return api('/api/admin/ops/assign', {
                    method: 'POST', body: { label: label, set: '' }
                }).then(function () {
                    note('ops:' + label, 'Runs nothing: every tool refuses until it is assigned.',
                        'is-bad');
                    say(banner, label + ' now runs nothing.', 'good');
                    state.cache.ops = null;
                    return load();
                });
            }
        });
    }

    function editSet(entry) {
        openDialog({
            title: 'The tools in ' + entry.name,
            intro: 'A set is a list of tool ids, one by one - never a pattern. Separating them ' +
                'with commas is the whole edit; the change is recorded with who made it.',
            fields: [{ name: 'tools', label: 'Tool ids', type: 'text',
                       value: (entry.tool_ids || []).join(', '),
                       help: 'Comma-separated. An empty list is a set that permits nothing.' }],
            confirmLabel: 'Save the set',
            submit: function (values) {
                var tools = values.tools.split(',')
                    .map(function (value) { return value.trim(); })
                    .filter(function (value) { return value.length > 0; });
                return api('/api/admin/ops/set', {
                    method: 'POST', body: { name: entry.name, tools: tools }
                }).then(function (result) {
                    say(banner, entry.name + ' now names ' + result.set.tools +
                        plural(result.set.tools, ' tool', ' tools') + '.', 'good');
                    state.cache.ops = null;
                    return load();
                });
            }
        });
    }

    // ---------------------------------------------------------------- wiring
    el('reqWaiting').addEventListener('click', function () {
        state.view.reqMode = 'waiting';
        renderRequests();
    });
    el('reqDecided').addEventListener('click', function () {
        state.view.reqMode = 'decided';
        renderRequests();
    });
    el('reqSearch').addEventListener('input', function (event) {
        state.view.reqSearch = event.target.value;
        renderRequests();
    });
    el('callerSearch').addEventListener('input', function (event) {
        state.view.callerSearch = event.target.value;
        state.view.callerPage = 1;
        renderCallers();
    });
    el('callerSort').addEventListener('change', function (event) {
        state.view.callerSort = event.target.value;
        state.view.callerPage = 1;
        renderCallers();
    });
    Array.prototype.forEach.call(document.querySelectorAll('.admin-seg[data-tab]'),
        function (button) {
            button.addEventListener('click', function () {
                setTab(button.getAttribute('data-tab'));
            });
        });
    el('usageLabel').addEventListener('change', function (event) {
        state.view.usageLabel = event.target.value;
        state.cache.usage = null;
        renderUsage();
    });
    el('runProgram').addEventListener('change', function (event) {
        state.view.runProgram = event.target.value.trim();
        state.cache.runs = null;
        renderRuns();
    });
    el('claimRunsBtn').addEventListener('click', claimRuns);
    el('claimArtefactsBtn').addEventListener('click', claimArtefacts);
    el('migrateBtn').addEventListener('click', migrateLimits);
    el('telegramChat').addEventListener('click', readTelegramChat);
    el('notifyEmailSave').addEventListener('click', saveNotifyEmail);
    el('inviteSend').addEventListener('click', sendInvitation);
    el('decidePending').addEventListener('click', function () {
        state.view.reqMode = 'waiting';
        renderRequests();
        el('requestsSection').scrollIntoView({ block: 'start' });
    });
    el('decidePilot').addEventListener('click', function () {
        el('pilotTable').scrollIntoView({ block: 'start' });
    });
    el('decideFailed').addEventListener('click', function () {
        el('pilotTable').scrollIntoView({ block: 'start' });
    });
    el('refreshBtn').addEventListener('click', function () {
        say(banner, '', '');
        retriedThisLoad = false;
        state.notices = {};
        load();
    });
    el('lockBtn').addEventListener('click', lock);

    function unlock() {
        state.secret = secretInput.value.trim();
        if (!state.secret) {
            say(loginMessage, 'Paste the admin secret.', 'bad');
            return;
        }
        api('/api/admin/session').then(function () {
            window.sessionStorage.setItem(STORAGE_KEY, state.secret);
            loginBox.hidden = true;
            panels.hidden = false;
            say(loginMessage, '', '');
            secretInput.value = '';
            return load();
        }).catch(function (error) {
            say(loginMessage, error.message, 'bad');
        });
    }

    function lock(message) {
        state.secret = '';
        window.sessionStorage.removeItem(STORAGE_KEY);
        closeMenu();
        closeDialog();
        panels.hidden = true;
        loginBox.hidden = false;
        keyBox.hidden = true;
        keyBox.innerHTML = '';
        requestsBody.innerHTML = '';
        callersBody.innerHTML = '';
        pilotBody.innerHTML = '';
        usageBody.innerHTML = '';
        runsBody.innerHTML = '';
        eventsBody.innerHTML = '';
        deletionsBody.innerHTML = '';
        if (message) { say(loginMessage, message, 'bad'); }
    }

    unlockButton.addEventListener('click', unlock);
    secretInput.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') { unlock(); }
    });

    var saved = window.sessionStorage.getItem(STORAGE_KEY);
    if (saved) {
        state.secret = saved;
        api('/api/admin/session').then(function () {
            loginBox.hidden = true;
            panels.hidden = false;
            loadNotifyEmail();
            loadInvitations();
            return load();
        }).catch(function (error) {
            // A tab that comes back to a locked screen with no sentence is a tab whose
            // secret rotated underneath it, and saying nothing is how that reads as a
            // broken page.
            lock(error && error.status === 401
                ? 'The stored secret was refused - this deployment holds a different one now. ' +
                  'Paste the current secret to unlock again.'
                : (error && error.message) || 'The admin view could not be reached.');
        });
    } else {
        loginBox.hidden = false;
    }
}());
