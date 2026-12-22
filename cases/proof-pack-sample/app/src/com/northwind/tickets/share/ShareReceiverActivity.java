package com.northwind.tickets.share;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/**
 * The exported component the sample is about.
 *
 * It does one thing: it answers any SEND intent with a fixed token and finishes.
 * The token is a constant compiled into the app, which is the point. A caller
 * outside the app can reach the component and gets a value back, and the value is
 * the same string in every install and for every caller, because it is a literal
 * in the DEX and not something the app issues to a session.
 *
 * That difference is what the pack's second claim is about: reachability is a
 * property of the delivered build, and a returned constant is not an account
 * credential however much it looks like one.
 */
public class ShareReceiverActivity extends Activity {

    public static final String DEMO_TOKEN = "NW-DEMO-TOKEN-0001";

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Intent result = new Intent();
        result.putExtra("token", DEMO_TOKEN);
        result.putExtra("account", "none");
        setResult(RESULT_OK, result);
        finish();
    }
}
