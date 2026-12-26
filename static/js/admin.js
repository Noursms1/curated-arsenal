// The admin view. Every call carries the secret in a header; nothing is stored
// server-side, and the secret lives in sessionStorage for this tab only.
(function () {
    'use strict';

    var STORAGE_KEY = 'arsenal-admin-secret';
    var HEADER = (window.ARSENAL_ADMIN && window.ARSENAL_ADMIN.header) || 'X-Arsenal-Admin';

    var secretInput = document.getElementById('secret');
    var unlockButton = document.getElementById('unlockBtn');
    var loginMessage = document.getElementById('loginMessage');
    var loginBox = document.getElementById('loginBox');
    var panels = document.getElementById('panels');
    var summaryLine = document.getElementById('summaryLine');
    var banner = document.getElementById('banner');
    var keyBox = document.getElementById('keyBox');
    var requestsBody = document.querySelector('#requestsTable tbody');
    var callersBody = document.querySelector('#callersTable tbody');
    var pilotBody = document.querySelector('#pilotTable tbody');
    var attention = document.getElementById('attention');
    var attentionPilot = document.getElementById('attentionPilot');
    var attentionPending = document.getElementById('attentionPending');
    var attentionFailed = document.getElementById('attentionFailed');
    var attentionNote = document.getElementById('attentionNote');
    var opsBody = document.getElementById('opsBody');
    var opsLog = document.getElementById('opsLog');
    var opsSetsLine = document.getElementById('opsSetsLine');
    var opsSetsBody = document.getElementById('opsSetsBody');
    var recordsBody = document.getElementById('recordsBody');
    var recordsTitle = document.getElementById('recordsTitle');
    var migrateOut = document.getElementById('migrateOut');

    var state = { secret: '', plans: [], defaultPlan: 'free' };

    function say(element, text, kind) {
        element.textContent = text || '';
        element.className = 'access-message ' + (kind || '');
    }

    // A bare number tells a reader nothing and sends them looking in the wrong place: a 410
    // from a removed preview deployment reads as a broken password. Each status gets a
    // sentence that names what to do about it.
    var STATUS_SENTENCES = {
        401: 'The admin secret was refused. Paste it again, and check it is the one this deployment holds.',
        403: 'The admin secret was accepted but this action is not allowed for it.',
        404: 'That route is not in this deployment. It exists on a newer branch that has not been deployed yet.',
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
                throw error;
            });
        });
    }

    function textCell(row, text, className) {
        var cell = document.createElement('td');
        cell.textContent = text == null || text === '' ? '—' : String(text);
        if (className) { cell.className = className; }
        row.appendChild(cell);
        return cell;
    }

    function button(label, className, handler) {
        var element = document.createElement('button');
        element.textContent = label;
        element.className = 'term-btn ' + (className || '');
        element.addEventListener('click', handler);
        return element;
    }

    /* Below 700px each row becomes a card, and a card needs its own labels: the table
     * header is not on screen beside it. The label is the header the column had. */
    var REQUEST_LABELS = ['When', 'Applicant', 'Address', 'What they asked for', 'Status',
                          'Decide'];
    var CALLER_LABELS = ['Label', 'Plan', 'Limits', 'Status', 'Created', 'Last used', 'Origin',
                         'Actions'];
    var PILOT_LABELS = ['Received', 'Asking as', 'From', 'Build', 'Claim',
                        'Evidence they have', 'Right to test', 'Needed by', 'Announcement',
                        'Actions'];
    var OPS_LABELS = ['Key', 'Set', 'Tools', 'Change'];

    function labelCells(row, labels) {
        Array.prototype.forEach.call(row.children, function (cell, index) {
            cell.setAttribute('data-label', labels[index] || '');
        });
    }

    function planSelect(current) {
        var select = document.createElement('select');
        select.className = 'access-select';
        state.plans.forEach(function (plan) {
            var option = document.createElement('option');
            option.value = plan.id;
            option.textContent = plan.label;
            if (plan.id === current) { option.selected = true; }
            select.appendChild(option);
        });
        return select;
    }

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
        keyBox.style.display = 'block';
        var heading = document.createElement('strong');
        heading.textContent = 'Key for ' + caller.label + ' (' + caller.plan + ')';
        keyBox.appendChild(heading);
        var value = document.createElement('code');
        value.className = 'access-key';
        value.textContent = key;
        keyBox.appendChild(value);
        var warning = document.createElement('p');
        warning.className = 'access-hint';
        warning.textContent = note;
        keyBox.appendChild(warning);
        keyBox.appendChild(button('Copy', '', function () {
            if (navigator.clipboard) {
                navigator.clipboard.writeText(key).then(function () {
                    say(banner, 'Key copied.', 'good');
                });
            }
        }));
        keyBox.appendChild(button('Hide', '', function () {
            keyOnScreen = false;
            keyBox.style.display = 'none';
            keyBox.innerHTML = '';
        }));
    }

    function renderAttention(requests, pilot) {
        var counts = pilot.announcements || {};
        var notSent = (counts.pending || 0) + (counts.failed || 0);
        var failed = counts.failed || 0;
        var pending = requests.pending || 0;
        setCount(attentionPilot, notSent);
        setCount(attentionPending, pending);
        setCount(attentionFailed, failed);
        var notifier = pilot.notifier || {};
        if (!notifier.configured && notSent > 0) {
            // Only what is actually missing, named one by one: a variable that is set but
            // wrong is a different problem, and a list that names all three sends him to
            // the wrong place.
            var missing = notifier.missing || [];
            var named = missing.length > 1
                ? missing.slice(0, -1).join(', ') + ' and ' + missing[missing.length - 1]
                : (missing[0] || '');
            attentionNote.textContent = 'Announcements cannot be sent: ' + named +
                (missing.length > 1 ? ' are not set.' : ' is not set.') +
                ' The requests are stored; nothing is lost.';
        } else {
            attentionNote.textContent = '';
        }
        attention.hidden = false;
    }

    function setCount(element, value) {
        if (!element) { return; }
        element.textContent = String(value);
        element.className = 'access-attention-number' + (value > 0 ? ' hot' : '');
    }

    function renderRequests(requests) {
        requestsBody.innerHTML = '';
        if (!requests.length) {
            var empty = document.createElement('tr');
            textCell(empty, 'No requests yet.', 'access-muted');
            empty.firstChild.colSpan = 6;
            requestsBody.appendChild(empty);
            return;
        }
        requests.forEach(function (item) {
            var row = document.createElement('tr');
            textCell(row, (item.created_at || '').replace('T', ' ').replace('Z', ''));
            textCell(row, item.name);
            textCell(row, item.email);
            var useCell = textCell(row, item.use_case, 'access-use-case');
            if (item.use_case) { useCell.title = item.use_case; }
            textCell(row, item.status);
            var actions = document.createElement('td');
            if (item.status === 'pending') {
                var labelInput = document.createElement('input');
                labelInput.type = 'text';
                labelInput.className = 'access-input';
                labelInput.placeholder = 'label';
                labelInput.value = (item.email || '').split('@')[0]
                    .toLowerCase().replace(/[^a-z0-9._-]+/g, '-').slice(0, 40);
                var select = planSelect(state.defaultPlan);
                var reasonInput = document.createElement('input');
                reasonInput.type = 'text';
                reasonInput.className = 'access-input';
                reasonInput.placeholder = 'reason (written to the record on reject)';
                var decide = document.createElement('div');
                decide.className = 'access-decide';
                var pair = document.createElement('div');
                pair.className = 'access-decide-pair';
                pair.appendChild(labelInput);
                pair.appendChild(select);
                decide.appendChild(pair);
                decide.appendChild(reasonInput);
                var buttons = document.createElement('div');
                buttons.className = 'access-decide-actions';
                // Said before the click, not after: the key exists once, and a reload loses it.
                var keyNote = document.createElement('div');
                keyNote.className = 'access-muted';
                keyNote.textContent = 'Approving creates the caller and shows its key once: ' +
                    'only the hash is stored, so the key cannot be shown again.';
                buttons.appendChild(button('Approve', 'access-primary', function () {
                    actions.querySelectorAll('button, input, select').forEach(function (node) {
                        node.disabled = true;
                    });
                    api('/api/admin/requests/' + encodeURIComponent(item.id) + '/approve', {
                        method: 'POST',
                        body: { label: labelInput.value, plan: select.value }
                    }).then(function (result) {
                        showKey(result.caller, result.key, result.note);
                        say(banner, 'Approved ' + result.caller.label + '.', 'good');
                        return load();
                    }).catch(function (error) {
                        say(banner, error.message, 'bad');
                        actions.querySelectorAll('button, input, select').forEach(function (node) {
                            node.disabled = false;
                        });
                    });
                }));
                buttons.appendChild(button('Reject', '', function () {
                    var note = reasonInput.value.trim();
                    if (!note) {
                        // A rejection with no reason is a decision the record cannot explain
                        // later, which is the one thing this page exists to prevent.
                        say(banner, 'A rejection needs a written reason: it is the only thing ' +
                            'the record keeps about why.', 'bad');
                        reasonInput.focus();
                        return;
                    }
                    api('/api/admin/requests/' + encodeURIComponent(item.id) + '/reject', {
                        method: 'POST',
                        body: { note: note }
                    }).then(function () {
                        say(banner, 'Rejected, with the reason on the record.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
                }));
                decide.appendChild(buttons);
                decide.appendChild(keyNote);
                actions.appendChild(decide);
            } else {
                textCell(actions, item.decided_note
                    ? item.status + ' \u00b7 ' + item.decided_note
                    : (item.decided_at ? 'decided' : ''), 'access-muted');
            }
            row.appendChild(actions);
            labelCells(row, REQUEST_LABELS);
            requestsBody.appendChild(row);
        });
    }

    /* A timestamp a person reads: a day and a time, not an ISO string that wraps in
     * the middle of the token inside a narrow table cell. */
    function whenShort(value) {
        var text = String(value || '');
        var months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
                      'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
        if (text.length < 10) { return text; }
        var month = months[Number(text.slice(5, 7)) - 1] || '';
        var day = String(Number(text.slice(8, 10)));
        if (text.length >= 16) {
            return text.slice(11, 16) + ' UTC, ' + day + ' ' + month;
        }
        return day + ' ' + month;
    }

    /* What this key may spend, beside the plan that sets it. The numbers come from the
     * same answer the holder sees in /settings, so the operator and the holder cannot
     * be looking at two different ceilings. */
    function limitsCell(caller) {
        var cell = document.createElement('td');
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
        if (quota) {
            numbers.push(quota.remaining + ' left');
        }
        cell.textContent = numbers.join(' \u00b7 ');
        var notes = [];
        if (quota && quota.resets_at) {
            notes.push('resets ' + whenShort(quota.resets_at));
        }
        if (caller.limits_source === 'exception' && caller.limits_expires_at) {
            notes.push('exception until ' + whenShort(caller.limits_expires_at));
        }
        if (caller.key_expires_at) {
            notes.push('key expires ' + whenShort(caller.key_expires_at));
        } else {
            notes.push('no expiry');
        }
        var line = document.createElement('div');
        line.className = 'access-muted';
        line.textContent = notes.join(' \u00b7 ');
        cell.appendChild(line);
        return cell;
    }

    function renderCallers(callers) {
        callersBody.innerHTML = '';
        if (!callers.length) {
            var empty = document.createElement('tr');
            textCell(empty, 'No callers yet.', 'access-muted');
            empty.firstChild.colSpan = 8;
            callersBody.appendChild(empty);
            return;
        }
        callers.forEach(function (caller) {
            var row = document.createElement('tr');
            textCell(row, caller.label);
            var planCell = document.createElement('td');
            var select = planSelect(caller.plan);
            planCell.appendChild(select);
            row.appendChild(planCell);
            row.appendChild(limitsCell(caller));
            // The word the owner acts on. "Suspended" reads as temporary; what it does is
            // refuse the key on its next request, which is a revocation in everything but name.
            textCell(row, caller.status === 'suspended' ? 'revoked' : caller.status,
                caller.status === 'active' ? 'access-good' : 'access-bad');
            textCell(row, (caller.created_at || '').replace('T', ' ').replace('Z', ''));
            textCell(row, caller.last_used_at
                ? caller.last_used_at.replace('T', ' ').replace('Z', '') : 'never');
            textCell(row, caller.origin);
            var actions = document.createElement('td');
            actions.appendChild(button('Save plan', '', function () {
                api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/plan', {
                    method: 'POST',
                    body: { plan: select.value }
                }).then(function (result) {
                    say(banner, result.caller.label + ' is now on ' + result.caller.plan + '.', 'good');
                    return load();
                }).catch(function (error) { say(banner, error.message, 'bad'); });
            }));
            if (caller.status === 'active') {
                actions.appendChild(button('Re-issue key', '', function () {
                    if (!window.confirm('Issue a new key for ' + caller.label + '? The old key ' +
                            'stops working on its next request, and the new one is shown once.')) {
                        return;
                    }
                    api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/reissue', {
                        method: 'POST'
                    }).then(function (result) {
                        showKey(result.caller, result.key, result.note);
                        say(banner, result.caller.label + ' has a new key. The old one is refused.',
                            'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
                }));
                actions.appendChild(button('Revoke', 'access-danger', function () {
                    if (!window.confirm('Revoke ' + caller.label + '? Its next request is refused, ' +
                            'and a revoked key is not reactivated here.')) {
                        return;
                    }
                    api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/suspend', {
                        method: 'POST'
                    }).then(function (result) {
                        say(banner, result.caller.label + ' is revoked. Its next request is refused.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
                }));
            } else {
                actions.appendChild(button('Reactivate', '', function () {
                    api('/api/admin/callers/' + encodeURIComponent(caller.id) + '/reactivate', {
                        method: 'POST'
                    }).then(function (result) {
                        say(banner, result.caller.label + ' is active again.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
                }));
            }
            row.appendChild(actions);
            labelCells(row, CALLER_LABELS);
            callersBody.appendChild(row);
        });
    }

    /* A failed announcement is a request the owner may never hear about. One attempt per
     * failed row per page load, and only when a notifier is actually configured: a retry
     * that fails on the same missing variable adds a try to the record and tells nobody
     * anything, which is noise rather than an attempt. The per-row button stays for a
     * deliberate retry. */
    var retriedThisLoad = false;

    function retryFailedAnnouncements(pilot) {
        if (retriedThisLoad) { return Promise.resolve(false); }
        var notifier = pilot.notifier || {};
        if (!notifier.configured) { return Promise.resolve(false); }
        var failed = (pilot.requests || []).filter(function (item) {
            return (item.notification || {}).state === 'failed';
        });
        if (!failed.length) { return Promise.resolve(false); }
        retriedThisLoad = true;
        return Promise.all(failed.map(function (item) {
            return api('/api/admin/pilot/' + encodeURIComponent(item.case_id) + '/notify',
                { method: 'POST' }).catch(function () { return null; });
        })).then(function () { return true; });
    }

    function load() {
        return Promise.all([
            api('/api/admin/requests'),
            api('/api/admin/callers'),
            api('/api/admin/session'),
            api('/api/admin/pilot'),
            api('/api/admin/ops')
        ]).then(function (results) {
            var requests = results[0];
            var callers = results[1];
            var session = results[2];
            var pilot = results[3];
            var ops = results[4];
            state.plans = (session.plans && session.plans.plans) || [];
            state.defaultPlan = (session.plans && session.plans.default) || 'free';
            summaryLine.textContent = requests.pending + ' pending · ' + callers.total +
                ' callers · ' + callers.active + ' active · ' + pilot.total +
                ' pilot requests · state store: ' +
                (session.access && session.access.state_store || 'unknown');
            renderRequests(requests.requests);
            renderCallers(callers.callers);
            renderPilot(pilot.requests);
            renderAttention(requests, pilot);
            renderOps(ops);
            return retryFailedAnnouncements(pilot).then(function (retried) {
                return retried ? load() : undefined;
            });
        }).catch(function (error) {
            if (error.status === 401 || error.status === 503) {
                lock();
                say(loginMessage, error.message, 'bad');
                return;
            }
            say(banner, error.message, 'bad');
        });
    }

    function readTelegramChat() {
        var out = document.querySelector('#telegramChatOut');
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
        });
    }

    var telegramChat = document.querySelector('#telegramChat');
    if (telegramChat) { telegramChat.addEventListener('click', readTelegramChat); }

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

    function renderPilot(requests) {
        pilotBody.innerHTML = '';
        if (!requests || !requests.length) {
            var empty = document.createElement('tr');
            textCell(empty, 'No pilot requests yet.', 'access-muted');
            empty.firstChild.colSpan = PILOT_LABELS.length + 1;
            pilotBody.appendChild(empty);
            return;
        }
        requests.forEach(function (item) {
            var row = document.createElement('tr');
            textCell(row, (item.submitted_at || '').replace('T', ' ').replace('Z', ''));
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
                : (notice.state === 'failed' ? 'failed (' + (notice.last_error || 'unknown') + ')'
                   : 'pending' + (notice.last_error ? ' (' + notice.last_error + ')' : ''));
            if (notice.attempts) { noticeText += ' · ' + notice.attempts + ' tries'; }
            textCell(row, noticeText, notice.state === 'sent' ? '' :
                (notice.state === 'failed' ? 'access-danger' : 'access-muted'));
            var actions = document.createElement('td');
            if (notice.state !== 'sent') {
                actions.appendChild(button('Retry announcement', '', function () {
                    api('/api/admin/pilot/' + encodeURIComponent(item.case_id) + '/notify',
                        { method: 'POST' })
                        .then(function (result) {
                            say(banner, 'Announcement: ' +
                                ((result.notification || {}).state || 'unknown') + '.', 'good');
                            return load();
                        }).catch(function (error) { say(banner, error.message, 'bad'); });
                }));
            }
            actions.appendChild(button('Copy answer', '', function () {
                api('/api/admin/pilot/' + encodeURIComponent(item.case_id) + '/answer')
                    .then(function (result) {
                        if (navigator.clipboard) {
                            navigator.clipboard.writeText(result.answer).then(function () {
                                say(banner, 'The answer for ' + result.case_id +
                                    ' is on the clipboard.', 'good');
                            });
                        }
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
            }));
            actions.appendChild(button('Delete', 'access-danger', function () {
                if (!window.confirm('Delete ' + item.case_id + '? Exactly this request goes.')) {
                    return;
                }
                api('/api/admin/pilot/' + encodeURIComponent(item.case_id), { method: 'DELETE' })
                    .then(function (result) {
                        say(banner, result.deleted + ' deleted, ' + result.remaining + ' left.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
            }));
            row.appendChild(actions);
            labelCells(row, PILOT_LABELS);
            pilotBody.appendChild(row);
        });
    }

    /* Read-only records: runs, key changes, deletions, usage. Each one is a list of
     * objects, so the table shows the fields in the order the route returns them. */
    function renderRecords(label, rows) {
        if (!recordsBody) { return; }
        recordsTitle.textContent = label + ' (' + rows.length + ' shown, newest first)';
        recordsBody.innerHTML = '';
        rows.slice(0, 100).forEach(function (row) {
            var tr = document.createElement('tr');
            Object.keys(row || {}).slice(0, 8).forEach(function (key) {
                var value = row[key];
                textCell(tr, value && typeof value === 'object' ? JSON.stringify(value) : value);
            });
            recordsBody.appendChild(tr);
        });
    }

    function loadRecords(path, key, label) {
        api(path).then(function (result) {
            renderRecords(label, result[key] || []);
        }).catch(function (error) { say(banner, error.message, 'bad'); });
    }

    /* Which tools a key may run. The set is a list of tool ids, one by one; this
     * panel changes the assignment and shows the log, and it never widens a set
     * silently: adding a tool to a set is an edit that says which tools moved. */
    function renderOps(ops) {
        if (!opsBody) { return; }
        opsBody.innerHTML = '';
        var setNames = (ops.sets || []).map(function (entry) { return entry.name; });
        (ops.inventory || []).forEach(function (row) {
            var tr = document.createElement('tr');
            textCell(tr, row.key_label);
            textCell(tr, row.set || 'none', row.assigned ? '' : 'access-danger');
            textCell(tr, String(row.tools));
            var actions = document.createElement('td');
            var select = document.createElement('select');
            select.className = 'access-select';
            setNames.forEach(function (name) {
                var option = document.createElement('option');
                option.value = name;
                option.textContent = name;
                if (name === row.set) { option.selected = true; }
                select.appendChild(option);
            });
            actions.appendChild(select);
            actions.appendChild(button('Assign', '', function () {
                api('/api/admin/ops/assign', { method: 'POST',
                    body: { label: row.key_label, set: select.value } })
                    .then(function () {
                        say(banner, row.key_label + ' is on ' + select.value + '.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
            }));
            actions.appendChild(button('Limits', '', function () {
                var daily = window.prompt('Daily quota for ' + row.label + ' (integer)', '100');
                if (daily === null) { return; }
                var rate = window.prompt('Requests per minute', '10');
                if (rate === null) { return; }
                var parallel = window.prompt('Concurrent runs', '1');
                if (parallel === null) { return; }
                var reason = window.prompt('Reason (recorded in the key\'s event list)', '');
                if (reason === null) { return; }
                var until = window.prompt('Ends at (YYYY-MM-DD)', '');
                if (until === null) { return; }
                api('/api/admin/callers/' + encodeURIComponent(row.label) + '/limits',
                    { method: 'POST', body: { daily_quota: Number(daily),
                                              rate_limit_per_minute: Number(rate),
                                              max_concurrency: Number(parallel),
                                              reason: reason, expires_at: until } })
                    .then(function () {
                        say(banner, 'Limits set for ' + row.label + '.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
            }));
            actions.appendChild(button('Clear limits', '', function () {
                api('/api/admin/callers/' + encodeURIComponent(row.label) + '/limits/clear',
                    { method: 'POST' })
                    .then(function () {
                        say(banner, row.label + ' is back on its plan\'s numbers.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
            }));
            actions.appendChild(button('Runs nothing', 'access-danger', function () {
                api('/api/admin/ops/assign', { method: 'POST',
                    body: { label: row.key_label, set: '' } })
                    .then(function () {
                        say(banner, row.key_label + ' now runs nothing.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
            }));
            tr.appendChild(actions);
            labelCells(tr, OPS_LABELS);
            opsBody.appendChild(tr);
        });
        if (opsSetsBody) {
            opsSetsBody.innerHTML = '';
            (ops.sets || []).forEach(function (entry) {
                var tr = document.createElement('tr');
                textCell(tr, entry.name);
                textCell(tr, String(entry.tools));
                textCell(tr, entry.review_by || 'no date');
                var cell = document.createElement('td');
                var field = document.createElement('input');
                field.type = 'text';
                field.className = 'access-select';
                field.value = (entry.tool_ids || []).join(', ');
                cell.appendChild(field);
                cell.appendChild(button('Save set', '', function () {
                    var tools = field.value.split(',')
                        .map(function (value) { return value.trim(); })
                        .filter(function (value) { return value.length > 0; });
                    api('/api/admin/ops/set', { method: 'POST',
                        body: { name: entry.name, tools: tools } })
                        .then(function (result) {
                            say(banner, entry.name + ' now names ' + result.set.tools +
                                ' tool(s).', 'good');
                            return load();
                        }).catch(function (error) { say(banner, error.message, 'bad'); });
                }));
                tr.appendChild(cell);
                labelCells(tr, ['Set', 'Tools', 'Review by', 'Tool ids']);
                opsSetsBody.appendChild(tr);
            });
        }
        if (opsSetsLine) {
            opsSetsLine.textContent = (ops.sets || []).map(function (entry) {
                return entry.name + ' (' + entry.tools + ' tools)';
            }).join(' · ') + ' · ' + (ops.tools_known || 0) + ' tools in the registry · ' +
                (ops.unassigned || []).length + ' key(s) with no set';
        }
        if (opsLog) {
            opsLog.innerHTML = '';
            (ops.log || []).slice().reverse().forEach(function (entry) {
                var li = document.createElement('li');
                li.textContent = entry.at + ' · ' + entry.actor + ' · ' + entry.action + ' ' +
                    entry.subject;
                opsLog.appendChild(li);
            });
        }
    }

    function unlock() {
        state.secret = secretInput.value.trim();
        if (!state.secret) {
            say(loginMessage, 'Paste the admin secret.', 'bad');
            return;
        }
        api('/api/admin/session').then(function () {
            window.sessionStorage.setItem(STORAGE_KEY, state.secret);
            loginBox.style.display = 'none';
            panels.style.display = 'block';
            say(loginMessage, '', '');
            secretInput.value = '';
            return load();
        }).catch(function (error) {
            say(loginMessage, error.message, 'bad');
        });
    }

    function lock() {
        state.secret = '';
        window.sessionStorage.removeItem(STORAGE_KEY);
        panels.style.display = 'none';
        loginBox.style.display = 'block';
        keyBox.style.display = 'none';
        keyBox.innerHTML = '';
        requestsBody.innerHTML = '';
        callersBody.innerHTML = '';
        pilotBody.innerHTML = '';
        if (opsBody) { opsBody.innerHTML = ''; }
        if (opsLog) { opsLog.innerHTML = ''; }
        if (attention) { attention.hidden = true; }
        if (attentionNote) { attentionNote.textContent = ''; }
    }

    unlockButton.addEventListener('click', unlock);
    secretInput.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') { unlock(); }
    });
    var migrateButton = document.getElementById('migrateLimits');
    if (migrateButton) {
        migrateButton.addEventListener('click', function () {
            api('/api/admin/limits/migrate', { method: 'POST' }).then(function (result) {
                migrateOut.textContent = JSON.stringify(result);
                say(banner, 'Limits migration ran.', 'good');
                return load();
            }).catch(function (error) { say(banner, error.message, 'bad'); });
        });
    }
    var recordButtons = [
        ['loadRuns', '/api/admin/history', 'runs', 'Runs'],
        ['loadEvents', '/api/admin/events', 'events', 'Key changes'],
        ['loadDeletions', '/api/admin/deletions', 'deletions', 'Deletions'],
        ['loadUsage', '/api/admin/usage', 'entries', 'Usage']
    ];
    recordButtons.forEach(function (spec) {
        var element = document.getElementById(spec[0]);
        if (element) {
            element.addEventListener('click', function () {
                loadRecords(spec[1], spec[2], spec[3]);
            });
        }
    });

    var openRun = document.getElementById('openRun');
    if (openRun) {
        openRun.addEventListener('click', function () {
            var runId = document.getElementById('runId').value.trim();
            if (!runId) { say(banner, 'Paste a run id.', 'bad'); return; }
            api('/api/admin/history/run/' + encodeURIComponent(runId))
                .then(function (result) {
                    renderRecords('Run ' + runId, [result.run || result]);
                }).catch(function (error) { say(banner, error.message, 'bad'); });
        });
    }
    var claimRuns = document.getElementById('claimRuns');
    if (claimRuns) {
        claimRuns.addEventListener('click', function () {
            api('/api/admin/history/claim', { method: 'POST' }).then(function (result) {
                say(banner, 'Claimed ' + (result.claimed == null ? 'the unowned runs' : result.claimed) +
                    '.', 'good');
                return load();
            }).catch(function (error) { say(banner, error.message, 'bad'); });
        });
    }

    document.getElementById('refreshBtn').addEventListener('click', function () {
        say(banner, '', '');
        retriedThisLoad = false;
        load();
    });
    document.getElementById('lockBtn').addEventListener('click', lock);

    var saved = window.sessionStorage.getItem(STORAGE_KEY);
    if (saved) {
        state.secret = saved;
        api('/api/admin/session').then(function () {
            loginBox.style.display = 'none';
            panels.style.display = 'block';
            return load();
        }).catch(function () {
            lock();
        });
    }
}());
