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
            try {
                sessionStorage.removeItem("arsenalKeyCheck");
            } catch (error) {
                /* nothing to clean up */
            }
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
     * so the secret inputs can be password fields that are never repopulated.
     *
     * Saving is a check, not just a store: the key is sent to /api/whoami and
     * the HackerOne pair to /api/hackerone/check, and the panel shows what came
     * back. A refused credential is not stored. When the check itself cannot
     * run (an outage), the credential is stored and the panel says so, so an
     * outage never blocks him from working.
     */
    const KEY_STATE = "arsenalKeyCheck";
    const H1_STATE = "arsenalHackerOneCheck";

    function readCheck(name) {
        try {
            return JSON.parse(sessionStorage.getItem(name) || "null");
        } catch (error) {
            return null;
        }
    }

    function writeCheck(name, value) {
        if (value) {
            sessionStorage.setItem(name, JSON.stringify(value));
        } else {
            sessionStorage.removeItem(name);
        }
    }

    function paint(element, check) {
        if (!element) {
            return;
        }
        const state = (check && check.state) || "idle";
        element.className = "h1-status h1-" + state;
        element.textContent = (check && check.message) || "";
    }

    function ok(message) {
        return { state: "ok", message: "\u2713 " + message };
    }

    function bad(message) {
        return { state: "bad", message: "\u2717 " + message };
    }

    function warn(message) {
        return { state: "warn", message: "! " + message };
    }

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
            '<button type="button" id="arsenal-key-save">Save and check</button>' +
            '<button type="button" id="arsenal-key-clear">Clear</button>' +
            '<span id="arsenal-key-status" class="h1-status"></span>' +
            '<h3>HackerOne API credentials</h3>' +
            '<p class="h1-hint">Optional. With these, a scan is checked against the ' +
            "program's real structured scope before any tool runs, and the response says " +
            "<code>verified_hackerone</code>. They stay in this browser tab, are used once " +
            "per lookup, and are never stored on the server.</p>" +
            '<input type="text" id="h1-user" placeholder="HackerOne API username" autocomplete="off" />' +
            '<input type="password" id="h1-token" placeholder="HackerOne API token" autocomplete="off" />' +
            '<button type="button" id="h1-save">Save and check</button>' +
            '<button type="button" id="h1-clear">Clear</button>' +
            '<span id="h1-status" class="h1-status"></span>' +
            "</div>";

        const keyInput = document.getElementById("arsenal-key-input");
        const keyStatus = document.getElementById("arsenal-key-status");
        const userInput = document.getElementById("h1-user");
        const tokenInput = document.getElementById("h1-token");
        const h1Status = document.getElementById("h1-status");

        const showKeyState = function () {
            if (!hasKey()) {
                paint(keyStatus, {
                    state: "idle",
                    message: "not set: a scan will be refused until you add it"
                });
                return;
            }
            paint(
                keyStatus,
                readCheck(KEY_STATE) || {
                    state: "warn",
                    message: "! saved in this tab, not checked yet. Save and check to confirm it."
                }
            );
        };

        const showHackeroneState = function () {
            const creds = hackeroneCredentials();
            if (!creds.username || !creds.token) {
                paint(h1Status, {
                    state: "idle",
                    message: "not set: scans will not be verified by HackerOne"
                });
                return;
            }
            paint(
                h1Status,
                readCheck(H1_STATE) || {
                    state: "warn",
                    message: "! saved in this tab, not checked yet. Save and check to confirm it."
                }
            );
        };

        document.getElementById("arsenal-key-save").addEventListener("click", async function () {
            const typed = (keyInput.value || "").trim();
            if (!typed) {
                paint(keyStatus, bad("Enter a key first."));
                return;
            }
            paint(keyStatus, { state: "checking", message: "checking the key..." });
            let response;
            try {
                response = await fetch("/api/whoami", { headers: { "X-Arsenal-Key": typed } });
            } catch (error) {
                setKey(typed);
                keyInput.value = "";
                const check = warn("Could not reach the server to check this key. Saved for this tab anyway.");
                writeCheck(KEY_STATE, check);
                paint(keyStatus, check);
                return;
            }
            if (response.ok) {
                let data = {};
                try {
                    data = await response.json();
                } catch (error) {
                    data = {};
                }
                const label = (data.result && data.result.key_label) || "";
                setKey(typed);
                keyInput.value = "";
                const check = ok("Key accepted" + (label ? " as " + label : "") + ".");
                writeCheck(KEY_STATE, check);
                paint(keyStatus, check);
                return;
            }
            clearKey();
            writeCheck(KEY_STATE, null);
            keyInput.value = "";
            paint(
                keyStatus,
                response.status === 401
                    ? bad("That key was refused: unknown or revoked. Nothing was saved.")
                    : bad("The check failed (HTTP " + response.status + "). Nothing was saved.")
            );
        });

        document.getElementById("arsenal-key-clear").addEventListener("click", function () {
            clearKey();
            writeCheck(KEY_STATE, null);
            keyInput.value = "";
            showKeyState();
        });

        document.getElementById("h1-save").addEventListener("click", async function () {
            const username = (userInput.value || "").trim();
            const token = (tokenInput.value || "").trim();
            if (!username || !token) {
                paint(h1Status, bad("Enter both the HackerOne username and the token."));
                return;
            }
            const key = sessionStorage.getItem(KEY) || "";
            if (!key) {
                paint(h1Status, bad("Save the Arsenal API key first: the check needs it."));
                return;
            }
            paint(h1Status, { state: "checking", message: "asking HackerOne who these belong to..." });
            let response;
            try {
                response = await fetch("/api/hackerone/check", {
                    method: "POST",
                    headers: {
                        "X-Arsenal-Key": key,
                        "X-HackerOne-Username": username,
                        "X-HackerOne-Token": token
                    }
                });
            } catch (error) {
                setHackeroneCredentials(username, token);
                tokenInput.value = "";
                const check = warn("Could not reach HackerOne to check these. Saved for this tab anyway.");
                writeCheck(H1_STATE, check);
                paint(h1Status, check);
                return;
            }
            if (response.status === 401) {
                paint(h1Status, bad("The Arsenal API key was refused, so the HackerOne check could not run."));
                return;
            }
            if (response.status !== 200) {
                setHackeroneCredentials(username, token);
                tokenInput.value = "";
                const check = warn(
                    "Could not check with HackerOne right now (HTTP " +
                        response.status +
                        "). Saved for this tab anyway."
                );
                writeCheck(H1_STATE, check);
                paint(h1Status, check);
                return;
            }
            let data = {};
            try {
                data = await response.json();
            } catch (error) {
                data = {};
            }
            const result = data.result || {};
            if (result.ok) {
                setHackeroneCredentials(username, token);
                tokenInput.value = "";
                const check = ok("HackerOne accepted the credentials as " + (result.username || username) + ".");
                writeCheck(H1_STATE, check);
                paint(h1Status, check);
                return;
            }
            clearHackeroneCredentials();
            writeCheck(H1_STATE, null);
            tokenInput.value = "";
            paint(h1Status, bad(result.message || "HackerOne refused these credentials. Nothing was saved."));
        });

        document.getElementById("h1-clear").addEventListener("click", function () {
            clearHackeroneCredentials();
            writeCheck(H1_STATE, null);
            userInput.value = "";
            tokenInput.value = "";
            showHackeroneState();
        });

        showKeyState();
        showHackeroneState();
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
