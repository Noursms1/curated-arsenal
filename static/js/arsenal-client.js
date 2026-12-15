/* Shared API client for the curated-arsenal UI.
 *
 * Every tool route now needs the shared secret and answers with one envelope
 * (see docs/API.md). This wrapper attaches the key, parses the envelope and
 * turns a denial into a readable line instead of a raw object dump.
 */
(function () {
    const KEY_STORAGE = "arsenalApiKey";

    function getKey() {
        let key = sessionStorage.getItem(KEY_STORAGE) || "";
        if (!key) {
            const entered = window.prompt(
                "Paste your arsenal API key. It stays in this browser tab only."
            );
            key = (entered || "").trim();
            if (key) {
                sessionStorage.setItem(KEY_STORAGE, key);
            }
        }
        return key;
    }

    function clearKey() {
        sessionStorage.removeItem(KEY_STORAGE);
    }

    async function arsenalFetch(url, options) {
        const settings = Object.assign({}, options || {});
        const headers = Object.assign({ "Content-Type": "application/json" }, settings.headers || {});
        const key = getKey();
        if (key) {
            headers["X-Arsenal-Key"] = key;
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
        return parts.join(" ");
    }

    function authorizationText(data) {
        const authorization = data && data.authorization;
        if (!authorization) {
            return "";
        }
        return "program " + authorization.program + " / scope " + authorization.asset;
    }

    window.arsenal = {
        fetch: arsenalFetch,
        errorText: errorText,
        authorizationText: authorizationText,
        getKey: getKey,
        clearKey: clearKey
    };
})();
