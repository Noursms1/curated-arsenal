/* Shared API client for the curated-arsenal UI.
 *
 * Two secrets live in this tab and nowhere else:
 *   - the arsenal API key, sent as X-Arsenal-Key
 *   - the HackerOne API username and token, sent as X-HackerOne-Username and
 *     X-HackerOne-Token so the server can pull the program's real scope
 *
 * Both are kept in sessionStorage, which dies with the tab. They are never put
 * in a URL, never written to the page, and never shown back to the user: every
 * secret field is only ever typed into, never filled from storage. The prompt
 * for the arsenal key is a fallback for when the panel was not used; the panel
 * is the path that works on a phone.
 */
(function () {
    const KEY = "arsenalApiKey";
    const H1_USER = "arsenalHackerOneUser";
    const H1_TOKEN = "arsenalHackerOneToken";

    /* Asked at most once per page load, so a dismissed or missing dialog does
     * not stall every scan. The settings panel is the reliable way in. */
    let askedForKey = false;

    function hasKey() {
        return Boolean(sessionStorage.getItem(KEY));
    }

    function getKey() {
        let key = sessionStorage.getItem(KEY) || "";
        if (!key && !askedForKey) {
            askedForKey = true;
            const entered = window.prompt(
                "Paste your arsenal API key. It stays in this browser tab only. " +
                    "You can also paste it into the settings panel on the page."
            );
            key = (entered || "").trim();
            if (key) {
                sessionStorage.setItem(KEY, key);
            }
        }
        return key;
    }

    function setKey(key) {
        const trimmed = (key || "").trim();
        if (trimmed) {
            sessionStorage.setItem(KEY, trimmed);
        } else {
            sessionStorage.removeItem(KEY);
        }
    }

    function clearKey() {
        sessionStorage.removeItem(KEY);
    }

    function hackeroneCredentials() {
        return {
            username: sessionStorage.getItem(H1_USER) || "",
            token: sessionStorage.getItem(H1_TOKEN) || ""
        };
    }

    function setHackeroneCredentials(username, token) {
        if (username) {
            sessionStorage.setItem(H1_USER, username.trim());
        } else {
            sessionStorage.removeItem(H1_USER);
        }
        if (token) {
            sessionStorage.setItem(H1_TOKEN, token.trim());
        } else {
            sessionStorage.removeItem(H1_TOKEN);
        }
    }

    function clearHackeroneCredentials() {
        sessionStorage.removeItem(H1_USER);
        sessionStorage.removeItem(H1_TOKEN);
    }

    async function arsenalFetch(url, options) {
        const settings = Object.assign({}, options || {});
        const headers = Object.assign({ "Content-Type": "application/json" }, settings.headers || {});
        const key = getKey();
        if (key) {
            headers["X-Arsenal-Key"] = key;
        }
        const creds = hackeroneCredentials();
        if (creds.username && creds.token) {
            headers["X-HackerOne-Username"] = creds.username;
            headers["X-HackerOne-Token"] = creds.token;
        }
        settings.headers = headers;
        const response = await fetch(url, settings);
        let data = {};
        try {
            data = await response.json();
        } catch (error) {
            data = {};
        }
        if (response.status === 401) {
            clearKey();
            askedForKey = true;
            if (data && typeof data === "object") {
                data.hint =
                    "Set the Arsenal API key in the settings panel on this page, " +
                    "then run again.";
            }
        }
        return { ok: response.ok, status: response.status, data: data };
    }

    function errorText(data) {
        if (!data || !data.error) {
            return "";
        }
        const error = data.error;
        const parts = [error.message || error.code || "Request failed"];
        if (error.detail && error.detail.reason) {
            parts.push("[" + error.detail.reason + "]");
        }
        if (data.scan_id) {
            parts.push("scan " + data.scan_id);
        }
        if (data.hint) {
            parts.push(data.hint);
        }
        return parts.join(" ");
    }

    function authorizationText(data) {
        const authorization = data && data.authorization;
        if (!authorization) {
            return "";
        }
        const label = {
            verified_hackerone: "verified by HackerOne",
            verified: "verified by committed scope",
            attested: "attested by you, not verified"
        }[authorization.verification] || authorization.verification;
        return "program " + authorization.program + " / scope " + authorization.scope_entry + " / " + label;
    }

    /* The settings panel. Injected so both pages share one implementation, and
     * so the token input can be a password field that is never repopulated. */
    function renderSettings(containerId) {
        const container = document.getElementById(containerId);
        if (!container) {
            return;
        }
        container.innerHTML =
            '<div class="h1-settings">' +
            '<h3>Arsenal API key</h3>' +
            '<p class="h1-hint">Required for every scan. This is this app\'s own key, ' +
            "not your HackerOne credentials, so a scan needs both. It stays in this " +
            'browser tab and is never stored on the server.</p>' +
            '<input type="password" id="arsenal-key-input" placeholder="Arsenal API key" autocomplete="off" />' +
            '<button type="button" id="arsenal-key-save">Save for this tab</button>' +
            '<button type="button" id="arsenal-key-clear">Clear</button>' +
            '<span id="arsenal-key-status" class="h1-status"></span>' +
            '<h3>HackerOne API credentials</h3>' +
            '<p class="h1-hint">Optional. With these, a scan is checked against the ' +
            "program's real structured scope before any tool runs, and the response says " +
            "<code>verified_hackerone</code>. They stay in this browser tab, are used once " +
            "per lookup, and are never stored on the server.</p>" +
            '<input type="text" id="h1-user" placeholder="HackerOne API username" autocomplete="off" />' +
            '<input type="password" id="h1-token" placeholder="HackerOne API token" autocomplete="off" />' +
            '<button type="button" id="h1-save">Save for this tab</button>' +
            '<button type="button" id="h1-clear">Clear</button>' +
            '<span id="h1-status" class="h1-status"></span>' +
            "</div>";
        const keyStatus = document.getElementById("arsenal-key-status");
        const refreshKey = function () {
            keyStatus.textContent = hasKey()
                ? "set for this tab"
                : "not set: a scan will be refused until you add it";
        };
        document.getElementById("arsenal-key-save").addEventListener("click", function () {
            setKey(document.getElementById("arsenal-key-input").value);
            document.getElementById("arsenal-key-input").value = "";
            refreshKey();
        });
        document.getElementById("arsenal-key-clear").addEventListener("click", function () {
            clearKey();
            document.getElementById("arsenal-key-input").value = "";
            refreshKey();
        });
        refreshKey();
        const status = document.getElementById("h1-status");
        const refresh = function () {
            const creds = hackeroneCredentials();
            status.textContent = creds.username && creds.token
                ? "set for this tab as " + creds.username
                : "not set: scans will not be verified by HackerOne";
        };
        document.getElementById("h1-save").addEventListener("click", function () {
            setHackeroneCredentials(
                document.getElementById("h1-user").value,
                document.getElementById("h1-token").value
            );
            document.getElementById("h1-token").value = "";
            refresh();
        });
        document.getElementById("h1-clear").addEventListener("click", function () {
            clearHackeroneCredentials();
            document.getElementById("h1-user").value = "";
            document.getElementById("h1-token").value = "";
            refresh();
        });
        refresh();
    }

    window.arsenal = {
        fetch: arsenalFetch,
        errorText: errorText,
        authorizationText: authorizationText,
        getKey: getKey,
        setKey: setKey,
        hasKey: hasKey,
        clearKey: clearKey,
        hackeroneCredentials: hackeroneCredentials,
        setHackeroneCredentials: setHackeroneCredentials,
        clearHackeroneCredentials: clearHackeroneCredentials,
        renderSettings: renderSettings
    };
})();
