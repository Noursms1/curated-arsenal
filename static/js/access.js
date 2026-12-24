// The public access-request form.
//
// The form posts as a form, so the page works with no script at all: the server
// answers with a receipt for what was sent, or with the form again and the
// reason it was refused. All this adds is that a second click on a slow
// connection cannot send the same request twice.
(function () {
    'use strict';

    var form = document.getElementById('accessForm');
    var button = document.getElementById('submitBtn');
    if (!form || !button) {
        return;
    }

    form.addEventListener('submit', function () {
        // Disabling the button does not stop the submission already under way;
        // it stops the second one, and it says on the page that something is
        // happening.
        button.disabled = true;
        button.textContent = 'Sending...';
    });

    // A page restored from the browser's back/forward cache keeps whatever the
    // script left behind, so the button is put back when that happens.
    window.addEventListener('pageshow', function () {
        button.disabled = false;
        button.textContent = 'Send request';
    });
}());
