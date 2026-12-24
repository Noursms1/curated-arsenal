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
            // The string the visitor was handed on their receipt, so an answer can
            // quote the same reference they already hold.
            var referenceCell = textCell(row, item.reference || '—');
            referenceCell.className = 'access-ref';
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
                actions.appendChild(labelInput);
                actions.appendChild(select);
                actions.appendChild(button('Approve', 'access-primary', function () {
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
                actions.appendChild(button('Reject', '', function () {
                    var note = window.prompt('Reason (optional, kept in the record):', '');
                    if (note === null) { return; }
                    api('/api/admin/requests/' + encodeURIComponent(item.id) + '/reject', {
                        method: 'POST',
                        body: { note: note }
                    }).then(function () {
                        say(banner, 'Rejected.', 'good');
                        return load();
                    }).catch(function (error) { say(banner, error.message, 'bad'); });
                }));
            } else {
                textCell(actions, item.decided_at ? 'decided' : '');
            }
            row.appendChild(actions);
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
            empty.firstChild.colSpan = 11;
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
            // What the caller actually did, from the runs already kept: the programs,
            // how many runs, and when the last one was. Read in one glance, so the
            // decision about the key is not made from the form answer alone.
            var activity = caller.activity || {};
            var runs = activity.runs || 0;
            textCell(row, runs ? String(runs) : 'none', runs ? '' : 'access-muted');
            var programsCell = document.createElement('td');
            if (!runs || !activity.programs || !activity.programs.length) {
                programsCell.textContent = 'no runs yet';
                programsCell.className = 'access-muted';
            } else {
                activity.programs.slice(0, 3).forEach(function (entry, index) {
                    if (index) { programsCell.appendChild(document.createElement('br')); }
                    var line = document.createElement('span');
                    line.textContent = entry.program + ' \u00b7 ' + entry.runs;
                    programsCell.appendChild(line);
                });
                if (activity.programs.length > 3) {
                    var more = document.createElement('div');
                    more.className = 'access-muted';
                    more.textContent = '+' + (activity.programs.length - 3) + ' more';
                    programsCell.appendChild(more);
                }
            }
            row.appendChild(programsCell);
            textCell(row, activity.last_run_at ? whenShort(activity.last_run_at) : 'never',
                activity.last_run_at ? '' : 'access-muted');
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
            callersBody.appendChild(row);
        });
    }

    function load() {
        return Promise.all([
            api('/api/admin/requests'),
            api('/api/admin/callers'),
            api('/api/admin/session'),
            api('/api/admin/pilot')
        ]).then(function (results) {
            var requests = results[0];
            var callers = results[1];
            var session = results[2];
            var pilot = results[3];
            state.plans = (session.plans && session.plans.plans) || [];
            state.defaultPlan = (session.plans && session.plans.default) || 'free';
            summaryLine.textContent = requests.pending + ' pending · ' + callers.total +
                ' callers · ' + callers.active + ' active · ' + pilot.total +
                ' pilot requests · state store: ' +
                (session.access && session.access.state_store || 'unknown');
            renderRequests(requests.requests);
            renderCallers(callers.callers);
            renderPilot(pilot.requests);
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
            out.textContent = 'chat id: ' + result.chat_id + ' - put it in ' + result.variable;
            out.className = 'access-muted';
        }).catch(function (error) {
            out.textContent = error.message;
            out.className = 'access-danger';
        });
    }

    var telegramChat = document.querySelector('#telegramChat');
    if (telegramChat) { telegramChat.addEventListener('click', readTelegramChat); }

    function renderPilot(requests) {
        pilotBody.innerHTML = '';
        if (!requests || !requests.length) {
            var empty = document.createElement('tr');
            textCell(empty, 'No pilot requests yet.', 'access-muted');
            empty.firstChild.colSpan = 10;
            pilotBody.appendChild(empty);
            return;
        }
        requests.forEach(function (item) {
            var row = document.createElement('tr');
            textCell(row, (item.submitted_at || '').replace('T', ' ').replace('Z', ''));
            var who = item.requester || {};
            textCell(row, [who.name, who.company, who.email].filter(Boolean).join(' · '));
            textCell(row, item.package_name);
            textCell(row, item.claim_label);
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
            pilotBody.appendChild(row);
        });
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
    }

    unlockButton.addEventListener('click', unlock);
    secretInput.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') { unlock(); }
    });
    document.getElementById('refreshBtn').addEventListener('click', function () {
        say(banner, '', '');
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
