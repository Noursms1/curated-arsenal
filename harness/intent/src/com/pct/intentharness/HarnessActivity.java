package com.pct.intentharness;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.ActivityInfo;
import android.content.pm.ComponentInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.IBinder;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * One intent, one record, one file.
 *
 * The harness is deliberately dumb. It reads a component list from the package
 * manager, or sends exactly one intent named by the caller, writes the result as
 * JSON, and finishes. It does not loop over components, it does not decide what
 * matters, and it does not try a second intent when the first one is refused.
 * The loop, the stop rule and the ranking live in engine/mobile_intent_survey.py,
 * where they can be tested without a device; what has to happen on the device
 * happens here and nowhere else.
 *
 * Why an Activity rather than a Service or a shell command: the intent has to be
 * sent by an ordinary unprivileged app, because that is the threat model a
 * program's exported-component clause names. `adb shell am start` would send it
 * as the shell user, which is not that app and has privileges the app does not.
 * And on API 26+ a background app may not start a service or an activity, so the
 * sender has to be in the foreground: an Activity the caller launches is the
 * simplest thing that is both unprivileged and foreground.
 *
 * Usage (through adb, or through the Termux script that does the same thing):
 *   am start -n com.pct.intentharness/.HarnessActivity \
 *     --es op list --es target com.example.app
 *   am start -n com.pct.intentharness/.HarnessActivity \
 *     --es op send --es target com.example.app --es kind activity \
 *     --es component com.example.app/.Main --es action android.intent.action.VIEW \
 *     --es data content://example/1 --es extras "k=v,k2=v2"
 *
 * Output: /sdcard/Android/data/com.pct.intentharness/files/{components,result}.json
 * (also written to the app's internal files dir), plus one logcat line per run.
 */
public final class HarnessActivity extends Activity {

    private static final String TAG = "PctIntentHarness";

    /** Set by sendJson so the on-device survey can read the outcome it just got. */
    private String lastOutcome = null;
    private String lastDetail = "";

    /** The activity result, when the target returns one inside the wait. */
    private CountDownLatch resultLatch = null;
    private int lastResultCode = Integer.MIN_VALUE;
    private Intent lastResultData = null;
    private static final int RESULT_WAIT_MS = 1500;
    private static final int BIND_WAIT_MS = 1500;
    private static final int ROWS_READ_CAP = 3;

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        lastResultCode = resultCode;
        lastResultData = data;
        if (resultLatch != null) {
            resultLatch.countDown();
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        // The platform delivers a second `am start` to a live instance as a new
        // intent rather than a new activity, and a harness that only worked from
        // onCreate would silently do nothing in that case. The driver polls for a
        // file either way, so re-running the op is safe.
        setIntent(intent);
        runOp(intent == null ? new Intent() : intent);
    }

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        runOp(getIntent() == null ? new Intent() : getIntent());
    }

    private void runOp(final Intent in) {
        final String op = str(in, "op", "list");
        final String target = str(in, "target", null);
        final String kind = str(in, "kind", null);
        final String component = str(in, "component", null);
        final String action = str(in, "action", null);
        final String data = str(in, "data", null);
        final String extras = str(in, "extras", "");

        final String fileName = "list".equals(op) ? "components.json" : "result.json";
        final String nonce = str(in, "nonce", null);
        final boolean[] done = new boolean[1];

        // A watchdog, because one component can wedge the whole op: bindService
        // blocks until the target's onBind returns, and a service that waits on a
        // network this device does not have can hold the caller for a minute. An
        // op that cannot finish still has to answer, or the caller learns nothing
        // and the next component is never reached.
        Thread watchdog = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Thread.sleep(20000);
                } catch (InterruptedException e) {
                    return;
                }
                if (!done[0]) {
                    write("{\"op\":\"error\",\"error\":\"harness_timeout\","
                            + "\"detail\":\"the op did not finish within 20s\"}", fileName);
                    Log.w(TAG, "HARNESS_TIMEOUT op=" + op);
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            finish();
                        }
                    });
                }
            }
        }, "harness-watchdog");
        watchdog.setDaemon(true);
        watchdog.start();

        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                String json;
                String name = "list".equals(op) ? "components.json" : "result.json";
                try {
                    if ("list".equals(op)) {
                        json = listJson(target);
                        name = "components.json";
                    } else if ("send".equals(op)) {
                        json = sendJson(target, kind, component, action, data, extras,
                                str(in, "marker", null));
                        name = "result.json";
                    } else if ("survey".equals(op)) {
                        json = surveyJson(target, str(in, "limit", "60"));
                        name = "survey.json";
                    } else {
                        json = errorJson("unknown_op", "op must be list or send, got " + op);
                        name = "result.json";
                    }
                } catch (Throwable t) {
                    // The file name stays the one the op asked for: a caller polling
                    // for components.json has to see the error where it expects the
                    // answer, not in a different file it never reads.
                    json = errorJson("harness_error", t.toString());
                    Log.e(TAG, "HARNESS_ERROR " + t, t);
                }
                if (nonce != null && json.endsWith("}")) {
                    // The nonce is the caller's answer to a stale read: both files
                    // stay where the last op left them, so a caller that finds a
                    // file before this op has written one would otherwise read the
                    // previous component's answer and believe it.
                    json = json.substring(0, json.length() - 1)
                            + ",\"nonce\":" + q(nonce) + "}";
                }
                write(json, name);
                done[0] = true;
                Log.i(TAG, "HARNESS_DONE op=" + op + " file=" + name);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        finish();
                    }
                });
            }
        }, "harness-worker");
        worker.start();
    }

    private static String str(Intent in, String key, String fallback) {
        String v = in.getStringExtra(key);
        return v == null || v.length() == 0 ? fallback : v;
    }

    /** android:permission lives on the concrete component type, not on ComponentInfo. */
    private static String permissionOf(ComponentInfo ci) {
        if (ci instanceof ActivityInfo) {
            return ((ActivityInfo) ci).permission;
        }
        if (ci instanceof ServiceInfo) {
            return ((ServiceInfo) ci).permission;
        }
        if (ci instanceof ProviderInfo) {
            // A provider has no single android:permission: the read guard is what
            // a query meets, and the write guard is recorded separately.
            return ((ProviderInfo) ci).readPermission;
        }
        return null;
    }

    /** The target's declared surface, as the package manager resolves it. */
    private String listJson(String target) throws Exception {
        if (target == null) {
            return errorJson("no_target", "op=list needs --es target <package>");
        }
        PackageManager pm = getPackageManager();
        int flags = PackageManager.GET_ACTIVITIES
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_PROVIDERS;
        PackageInfo pi = pm.getPackageInfo(target, flags);

        StringBuilder b = new StringBuilder(4096);
        b.append("{\"op\":\"list\",\"target\":").append(q(target));
        b.append(",\"package\":{");
        b.append("\"versionName\":").append(q(pi.versionName));
        b.append(",\"versionCode\":").append(pi.versionCode);
        b.append(",\"targetSdk\":").append(pi.applicationInfo.targetSdkVersion);
        b.append(",\"debuggable\":").append(
                (pi.applicationInfo.flags & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0);
        b.append("},\"harness\":{");
        b.append("\"package\":").append(q(getPackageName()));
        b.append(",\"targetSdk\":").append(getApplicationInfo().targetSdkVersion);
        b.append("},\"components\":[");

        List<String> items = new ArrayList<String>();
        if (pi.activities != null) {
            for (ActivityInfo a : pi.activities) {
                items.add(componentJson("activity", a, a.launchMode, null));
            }
        }
        if (pi.services != null) {
            for (ServiceInfo s : pi.services) {
                items.add(componentJson("service", s, null, null));
            }
        }
        if (pi.providers != null) {
            for (ProviderInfo p : pi.providers) {
                items.add(componentJson("provider", p, null, p.authority));
            }
        }
        if (pi.receivers != null) {
            for (ActivityInfo r : pi.receivers) {
                items.add(componentJson("receiver", r, null, null));
            }
        }
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                b.append(',');
            }
            b.append(items.get(i));
        }
        b.append("]}");
        Log.i(TAG, "HARNESS_LIST target=" + target + " components=" + items.size());
        return b.toString();
    }

    private String componentJson(String kind, ComponentInfo ci, Integer launchMode, String authority) {
        StringBuilder c = new StringBuilder(512);
        c.append("{\"kind\":").append(q(kind));
        c.append(",\"name\":").append(q(ci.name));
        // The resolved export flag: the package manager has already applied the
        // implicit-export default for a component that declares a filter and no
        // explicit android:exported on a targetSdk below 31, so this is the value
        // the platform acts on rather than the attribute as written.
        c.append(",\"exported\":").append(ci.exported);
        c.append(",\"permission\":").append(q(permissionOf(ci)));
        c.append(",\"enabled\":").append(ci.enabled);
        c.append(",\"process\":").append(q(ci.processName));
        if (launchMode != null) {
            c.append(",\"launchMode\":").append(launchMode.intValue());
        }
        if (ci instanceof ProviderInfo) {
            ProviderInfo p = (ProviderInfo) ci;
            c.append(",\"authority\":").append(q(p.authority));
            c.append(",\"readPermission\":").append(q(p.readPermission));
            c.append(",\"writePermission\":").append(q(p.writePermission));
            c.append(",\"grantUriPermissions\":").append(p.grantUriPermissions);
            c.append(",\"multiprocess\":").append(p.multiprocess);
        } else if (authority != null) {
            c.append(",\"authority\":").append(q(authority));
        }
        c.append("}");
        return c.toString();
    }

    /** Exactly one intent, sent to exactly one named component. */
    private String sendJson(String target, String kind, String component,
                            String action, String data, String extras, String marker) throws Exception {
        if (target == null || component == null || kind == null) {
            return errorJson("bad_request", "op=send needs target, kind and component");
        }
        ComponentName cn = new ComponentName(target, component);
        Intent in = new Intent();
        in.setComponent(cn);
        if (action != null) {
            in.setAction(action);
        }
        if (data != null) {
            in.setData(Uri.parse(data));
        }
        Map<String, String> extraMap = parseExtras(extras);
        for (Map.Entry<String, String> e : extraMap.entrySet()) {
            in.putExtra(e.getKey(), e.getValue());
        }
        if (marker != null) {
            // The marker is the whole point of a marker run: a value that cannot
            // occur naturally, carried in the one extra this intent has, and in
            // the data URI when there is one, so that wherever it comes back out
            // it can be recognised without ambiguity. It is inert - a random
            // string, not a payload - and it is never shaped like a URL, a package
            // name or an action, so a component that chokes on it choked on a
            // random string rather than on an attack.
            in.putExtra("pct_marker", marker);
            if (data != null) {
                String separator = data.contains("?") ? "&" : "?";
                data = data + separator + "pct_marker=" + marker;
                in.setData(Uri.parse(data));
            }
        }

        long t0 = System.currentTimeMillis();
        String outcome;
        String detail = "";
        String dataBack = "null";

        if ("activity".equals(kind)) {
            // startActivityForResult rather than startActivity: the question is
            // not only whether the component accepts the intent, but whether it
            // hands anything back. A target that never finishes sends no result,
            // and the wait is short so one unresponsive component cannot hold the
            // survey. No NEW_TASK flag: a result cannot be delivered across tasks.
            final CountDownLatch started = new CountDownLatch(1);
            final String[] startError = new String[1];
            resultLatch = new CountDownLatch(1);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        startActivityForResult(in, 4201);
                    } catch (Throwable t) {
                        startError[0] = t.toString();
                    } finally {
                        started.countDown();
                    }
                }
            });
            try {
                started.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
            }
            if (startError[0] != null) {
                String message = startError[0];
                if (message.contains("SecurityException")) {
                    outcome = "refused";
                } else if (message.contains("ActivityNotFoundException")) {
                    outcome = "not_found";
                } else {
                    outcome = "threw";
                }
                detail = message;
            } else {
                outcome = "started";
                try {
                    if (resultLatch.await(RESULT_WAIT_MS, TimeUnit.MILLISECONDS)) {
                        outcome = "started_with_result";
                        dataBack = resultJson(lastResultCode, lastResultData);
                    } else {
                        detail = "no result within " + RESULT_WAIT_MS + "ms";
                    }
                } catch (InterruptedException ignored) {
                }
            }
        } else if ("service".equals(kind)) {
            // bindService rather than startService: a bind reports whether the
            // platform let us in (false on a permission we do not hold) and
            // whether the service handed back a binder, which a start cannot.
            // One intent either way - the choice is which single call to make.
            final CountDownLatch latch = new CountDownLatch(1);
            final boolean[] connected = new boolean[1];
            final boolean[] nullBinding = new boolean[1];
            final String[] descriptor = new String[1];
            ServiceConnection conn = new ServiceConnection() {
                @Override
                public void onServiceConnected(ComponentName name, IBinder binder) {
                    connected[0] = true;
                    if (binder != null) {
                        try {
                            descriptor[0] = binder.getInterfaceDescriptor();
                        } catch (Throwable ignored) {
                            descriptor[0] = null;
                        }
                    }
                    latch.countDown();
                }

                @Override
                public void onServiceDisconnected(ComponentName name) {
                }

                @Override
                public void onNullBinding(ComponentName name) {
                    nullBinding[0] = true;
                    latch.countDown();
                }
            };
            try {
                boolean bound = bindService(in, conn, Context.BIND_AUTO_CREATE);
                if (!bound) {
                    outcome = "refused";
                    detail = "bindService returned false (not found, not exported, or a permission we do not hold)";
                } else {
                    latch.await(BIND_WAIT_MS, TimeUnit.MILLISECONDS);
                    if (connected[0]) {
                        outcome = "bound";
                        detail = descriptor[0] == null ? "connected, no interface descriptor" : descriptor[0];
                    } else if (nullBinding[0]) {
                        outcome = "null_binding";
                        detail = "the service accepted the binding and returned no binder";
                    } else {
                        outcome = "bound_no_callback";
                        detail = "bound, no callback within " + BIND_WAIT_MS + "ms";
                    }
                    try {
                        unbindService(conn);
                    } catch (Throwable ignored) {
                    }
                }
            } catch (SecurityException e) {
                outcome = "refused";
                detail = e.toString();
            } catch (Throwable t) {
                outcome = "threw";
                detail = t.toString();
            }
        } else if ("receiver".equals(kind)) {
            // A plain broadcast carries no result channel: the receiver cannot
            // hand anything back and the sender cannot ask. Sending an ordered
            // broadcast to capture a result code would be a different intent with
            // different delivery semantics, so it is not done here. What this
            // records is that the broadcast was accepted, and the crash buffer
            // and process check say what it did to the target.
            try {
                sendBroadcast(in);
                outcome = "sent";
                detail = "broadcast sent; a plain broadcast has no result channel";
            } catch (Throwable t) {
                outcome = "threw";
                detail = t.toString();
            }
        } else if ("provider".equals(kind)) {
            // The driver passes the content URI as --es data, built from the
            // authority in the component dump. Falling back to the class name is
            // a last resort so a hand-run probe without --es data still produces
            // a record rather than a null pointer.
            Uri uri = data != null ? Uri.parse(data) : Uri.parse("content://" + component);
            try {
                Cursor c = getContentResolver().query(uri, null, null, null, null);
                if (c == null) {
                    outcome = "query_null";
                    detail = "query returned null for " + uri;
                } else {
                    outcome = "queried";
                    dataBack = cursorJson(c);
                    c.close();
                }
            } catch (SecurityException e) {
                outcome = "refused";
                detail = e.toString();
            } catch (Throwable t) {
                outcome = "threw";
                detail = t.toString();
            }
        } else {
            return errorJson("unknown_kind", "kind must be activity, service, receiver or provider");
        }

        lastOutcome = outcome;
        lastDetail = detail;
        StringBuilder b = new StringBuilder(2048);
        b.append("{\"op\":\"send\",\"target\":").append(q(target));
        b.append(",\"kind\":").append(q(kind));
        b.append(",\"component\":").append(q(component));
        b.append(",\"intent\":{\"action\":").append(q(action));
        b.append(",\"data\":").append(q(data));
        b.append(",\"extras\":").append(mapJson(extraMap)).append("}");
        b.append(",\"outcome\":").append(q(outcome));
        b.append(",\"detail\":").append(q(detail));
        b.append(",\"data_back\":").append(dataBack);
        b.append(",\"marker\":").append(q(marker));
        b.append(",\"elapsed_ms\":").append(System.currentTimeMillis() - t0);
        b.append("}");
        return b.toString();
    }

    /**
     * The cursor's shape, not its contents: column names, row count, and which
     * columns hold a non-null value in the first few rows.
     *
     * Values are deliberately not read. The question this pass answers is whether
     * an unprivileged app can reach data it should not have, and the shape answers
     * it: a column called "email" with values in it is the finding. Copying the
     * rows would put a user's data into a CI artifact for no extra certainty.
     */
    private String cursorJson(Cursor c) {
        StringBuilder b = new StringBuilder(512);
        String[] cols = c.getColumnNames();
        b.append("{\"columns\":[");
        for (int i = 0; i < cols.length; i++) {
            if (i > 0) {
                b.append(',');
            }
            b.append(q(cols[i]));
        }
        b.append("],\"row_count\":").append(c.getCount());
        int read = 0;
        int[] filled = new int[cols.length];
        try {
            while (read < ROWS_READ_CAP && c.moveToNext()) {
                for (int i = 0; i < cols.length; i++) {
                    if (!c.isNull(i)) {
                        filled[i]++;
                    }
                }
                read++;
            }
        } catch (Throwable ignored) {
        }
        b.append(",\"rows_read\":").append(read);
        b.append(",\"columns_with_values\":[");
        boolean first = true;
        for (int i = 0; i < cols.length; i++) {
            if (filled[i] > 0) {
                if (!first) {
                    b.append(',');
                }
                b.append(q(cols[i]));
                first = false;
            }
        }
        b.append("]}");
        return b.toString();
    }

    private static Map<String, String> parseExtras(String spec) {
        Map<String, String> out = new LinkedHashMap<String, String>();
        if (spec == null || spec.length() == 0) {
            return out;
        }
        for (String pair : spec.split(",")) {
            if (pair.length() == 0) {
                continue;
            }
            int eq = pair.indexOf('=');
            if (eq < 0) {
                out.put(pair.trim(), "");
            } else {
                out.put(pair.substring(0, eq).trim(), pair.substring(eq + 1));
            }
        }
        return out;
    }

    private static String mapJson(Map<String, String> m) {
        StringBuilder b = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, String> e : m.entrySet()) {
            if (!first) {
                b.append(',');
            }
            b.append(q(e.getKey())).append(':').append(q(e.getValue()));
            first = false;
        }
        return b.append('}').toString();
    }

    /**
     * What the target handed back through setResult, if anything.
     *
     * The data URI and the extras keys are kept, and the values of the extras are
     * kept too: this is the response to one intent the harness itself sent, on a
     * device the operator controls, and a marker that comes back here is the
     * cleanest possible evidence that the value travelled. A result that carries
     * nothing says so rather than reading as an empty success.
     */
    private static String resultJson(int code, Intent data) {
        StringBuilder b = new StringBuilder(512);
        b.append("{\"code\":").append(code);
        if (data == null) {
            b.append(",\"data\":null,\"extras\":{}");
        } else {
            b.append(",\"data\":").append(q(data.getDataString()));
            b.append(",\"action\":").append(q(data.getAction()));
            b.append(",\"extras\":{");
            Bundle bundle = data.getExtras();
            boolean first = true;
            if (bundle != null) {
                for (String key : bundle.keySet()) {
                    Object value = bundle.get(key);
                    if (!first) {
                        b.append(',');
                    }
                    b.append(q(key)).append(':').append(q(String.valueOf(value)));
                    first = false;
                }
            }
            b.append("}");
        }
        b.append("}");
        return b.toString();
    }

    private static String errorJson(String code, String detail) {
        StringBuilder b = new StringBuilder(256);
        b.append("{\"op\":\"error\",\"error\":").append(q(code));
        b.append(",\"detail\":").append(q(detail)).append("}");
        return b.toString();
    }

    /**
     * Both storage locations, on purpose: the internal one is the durable copy
     * (readable with run-as), and the external app-specific one is what a phone
     * with no adb can pull, which is the Termux path. Neither needs a permission.
     */
    /**
     * Who this caller is, in the caller's own words.
     *
     * The claim a run like this carries is that an unrelated application reached the
     * component, and a driver reading it off the device could only guess at what the
     * caller believed itself to be. So every result carries the harness's own package
     * name and the UID the platform gave it, written by the process that sent the
     * intent. Nothing here is inferred from the build: the values are read at runtime.
     */
    private String withCaller(String json) {
        if (json == null || !json.endsWith("}")) {
            return json;
        }
        String caller = "{\"package\":" + q(getPackageName())
                + ",\"uid\":" + q(String.valueOf(android.os.Process.myUid())) + "}";
        return json.substring(0, json.length() - 1) + ",\"harness\":" + caller + "}";
    }

    private void write(String json, String name) {
        json = withCaller(json);
        File[] dirs = new File[] {getFilesDir(), getExternalFilesDir(null)};
        for (File dir : dirs) {
            if (dir == null) {
                continue;
            }
            File target = new File(dir, name);
            Writer w = null;
            try {
                if (!dir.exists()) {
                    dir.mkdirs();
                }
                w = new OutputStreamWriter(new FileOutputStream(target), "UTF-8");
                w.write(json);
                w.flush();
                Log.i(TAG, "HARNESS_WROTE " + target.getAbsolutePath() + " bytes=" + json.length());
            } catch (Throwable t) {
                Log.w(TAG, "HARNESS_WRITE_FAILED " + target + " " + t);
            } finally {
                if (w != null) {
                    try {
                        w.close();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
        // One line, so a reader tailing logcat sees the record without the file.
        // Only for a single result: a component list is too long for one log line
        // and the file is the record.
        if (!"components.json".equals(name)) {
            Log.i(TAG, "HARNESS_RESULT " + json);
        }
    }

    /** JSON string escaping. Hand-rolled because the harness has no dependencies. */
    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder(s.length() + 2);
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    b.append("\\\"");
                    break;
                case '\\':
                    b.append("\\\\");
                    break;
                case '\n':
                    b.append("\\n");
                    break;
                case '\r':
                    b.append("\\r");
                    break;
                case '\t':
                    b.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        b.append('"');
        return b.toString();
    }

    /**
     * The on-device survey: the same loop the adb driver runs, done here so a
     * phone with no adb can run it.
     *
     * The one thing it cannot do the same way is attribute a crash. A third-party
     * app cannot read another app's crash buffer, and an app that could would not
     * be the unprivileged app the threat model names. What it can ask the system
     * for, from API 30, is the target's exit reasons; `crash_observability` says
     * whether that answer is available on this device, so a survey that saw no
     * crash does not read as a survey that proved there was none.
     */
    private String surveyJson(String target, String limitStr) throws Exception {
        if (target == null) {
            return errorJson("no_target", "op=survey needs --es target <package>");
        }
        int limit = 60;
        try {
            limit = Integer.parseInt(limitStr);
        } catch (Throwable ignored) {
        }
        PackageManager pm = getPackageManager();
        int flags = PackageManager.GET_ACTIVITIES
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_PROVIDERS;
        PackageInfo pi = pm.getPackageInfo(target, flags);

        StringBuilder b = new StringBuilder(16384);
        b.append("{\"op\":\"survey\",\"target\":").append(q(target));
        b.append(",\"package\":{\"versionName\":").append(q(pi.versionName));
        b.append(",\"versionCode\":").append(pi.versionCode).append("}");
        b.append(",\"crash_observability\":").append(q(crashObservability(target)));
        b.append(",\"session\":\"no_session\",\"records\":[");

        List<String> records = new ArrayList<String>();
        String stopped = null;
        int index = 0;
        long deadline = System.currentTimeMillis() + 180000L;
        String[] kinds = new String[] {"provider", "service", "activity", "receiver"};
        survey:
        for (String kind : kinds) {
            ComponentInfo[] list;
            if ("provider".equals(kind)) {
                list = pi.providers;
            } else if ("service".equals(kind)) {
                list = pi.services;
            } else if ("activity".equals(kind)) {
                list = pi.activities;
            } else {
                list = pi.receivers;
            }
            if (list == null) {
                continue;
            }
            for (ComponentInfo ci : list) {
                if (!ci.exported) {
                    continue;
                }
                if (index >= limit) {
                    stopped = "limit:" + limit;
                    break survey;
                }
                if (System.currentTimeMillis() > deadline) {
                    stopped = "deadline";
                    break survey;
                }
                String data = null;
                if ("provider".equals(kind) && ci instanceof ProviderInfo) {
                    String authority = ((ProviderInfo) ci).authority;
                    if (authority != null) {
                        data = "content://" + authority;
                    }
                }
                long t0 = System.currentTimeMillis();
                String record = sendJson(target, kind, ci.name, null, data, "", null);
                boolean crashed = sawCrash(target, t0);
                records.add("{\"index\":" + index + ",\"kind\":" + q(kind)
                        + ",\"component\":" + q(ci.name)
                        + ",\"crashed\":" + crashed + ",\"record\":" + record + "}");
                index++;
                if (crashed) {
                    stopped = "crash:" + ci.name;
                    break survey;
                }
            }
        }
        for (int i = 0; i < records.size(); i++) {
            if (i > 0) {
                b.append(',');
            }
            b.append(records.get(i));
        }
        b.append("],\"surveyed\":").append(index);
        b.append(",\"stopped\":").append(q(stopped));
        b.append(",\"class_closed\":").append(q(stopped != null && stopped.startsWith("crash") ? "crash_only" : null));
        b.append("}");
        Log.i(TAG, "HARNESS_SURVEY target=" + target + " surveyed=" + index + " stopped=" + stopped);
        return b.toString();
    }

    private android.app.ActivityManager activityManager() {
        return (android.app.ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
    }

    private String crashObservability(String target) {
        if (android.os.Build.VERSION.SDK_INT < 30) {
            return "unavailable_below_api30";
        }
        try {
            activityManager().getHistoricalProcessExitReasons(target, 0, 1);
            return "app_side_exit_info";
        } catch (SecurityException e) {
            return "unavailable_security_exception";
        } catch (Throwable t) {
            return "unavailable";
        }
    }

    private boolean sawCrash(String target, long sinceMs) {
        if (android.os.Build.VERSION.SDK_INT < 30) {
            return false;
        }
        try {
            for (android.app.ApplicationExitInfo info
                    : activityManager().getHistoricalProcessExitReasons(target, 0, 5)) {
                if (info.getTimestamp() < sinceMs) {
                    continue;
                }
                int reason = info.getReason();
                if (reason == android.app.ApplicationExitInfo.REASON_CRASH
                        || reason == android.app.ApplicationExitInfo.REASON_CRASH_NATIVE) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }
}
