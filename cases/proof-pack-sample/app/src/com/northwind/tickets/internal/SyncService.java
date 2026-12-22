package com.northwind.tickets.internal;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/**
 * The non-exported service in the sample.
 *
 * It binds to nothing and does nothing. It is here so the manifest has a
 * component another app cannot reach, which is the other half of the third
 * claim: a claim about forwarding into it has to show the call site, and no
 * reader in the pipeline follows an intent from a component to a call site.
 */
public class SyncService extends Service {

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
