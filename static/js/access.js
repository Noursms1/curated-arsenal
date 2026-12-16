// The public access-request form. It posts JSON and says what happened.
// Nothing here holds a credential: the form is for people who have none.
(function () {
    'use strict';

    var form = document.getElementById('accessForm');
    var button = document.getElementById('submitBtn');
    var message = document.getElementById('accessMessage');

    function show(text, kind) {
        message.textContent = text;
        message.className = 'access-message ' + (kind || '');
    }

    function errorText(payload, fallback) {
        if (payload && payload.error && payload.error.message) {
            return payload.error.message;
        }
        return fallback;
    }

    form.addEventListener('submit', function (event) {
        event.preventDefault();
        var body = {
            name: document.getElementById('name').value,
            email: document.getElementById('email').value,
            use_case: document.getElementById('use_case').value
        };
        if (!body.name.trim() || !body.email.trim() || body.use_case.trim().length < 10) {
            show('Fill in all three fields. The last one needs a sentence.', 'bad');
            return;
        }
        button.disabled = true;
        show('Sending...', '');
        fetch('/api/access/request', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        }).then(function (response) {
            return response.json().catch(function () { return null; }).then(function (payload) {
                return { ok: response.ok, status: response.status, payload: payload };
            });
        }).then(function (result) {
            if (result.ok) {
                form.reset();
                show('Request received. You will hear back at the address you gave.', 'good');
            } else if (result.status === 429) {
                show(errorText(result.payload, 'Too many requests from this address. Try again later.'), 'bad');
            } else {
                show(errorText(result.payload, 'That request was not accepted.'), 'bad');
            }
        }).catch(function () {
            show('Could not reach the server. Try again.', 'bad');
        }).then(function () {
            button.disabled = false;
        });
    });
}());
