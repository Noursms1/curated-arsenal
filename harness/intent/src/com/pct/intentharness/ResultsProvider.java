package com.pct.intentharness;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Read-only access to the harness's own output files.
 *
 * Why this exists: the Termux path has no adb. On Android 11+ another app cannot
 * read /sdcard/Android/data/&lt;pkg&gt;/files, and asking for storage permission to
 * move a JSON file would make the harness request a dangerous permission it does
 * not need for its actual job. A provider on the harness's own authority is
 * readable by any app on the device with one command (`content read --uri ...`),
 * needs no permission, and exposes nothing but the records the harness wrote.
 *
 * It serves exactly two file names and nothing else: no path traversal, no
 * listing, no write.
 */
public final class ResultsProvider extends ContentProvider {

    public static final String AUTHORITY = "com.pct.intentharness.results";

    private static final String[] ALLOWED = {"result.json", "components.json", "survey.json"};

    @Override
    public boolean onCreate() {
        return true;
    }

    private File fileFor(Uri uri) throws FileNotFoundException {
        String name = uri.getLastPathSegment();
        boolean allowed = false;
        for (String candidate : ALLOWED) {
            if (candidate.equals(name)) {
                allowed = true;
                break;
            }
        }
        if (!allowed || getContext() == null) {
            throw new FileNotFoundException("not served: " + name);
        }
        File file = new File(getContext().getFilesDir(), name);
        if (!file.exists()) {
            throw new FileNotFoundException("not written yet: " + name);
        }
        return file;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (mode != null && mode.contains("w")) {
            throw new FileNotFoundException("read-only provider");
        }
        return ParcelFileDescriptor.open(fileFor(uri), ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public String getType(Uri uri) {
        return "application/json";
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        try {
            File file = fileFor(uri);
            MatrixCursor cursor = new MatrixCursor(new String[] {"name", "bytes"});
            cursor.addRow(new Object[] {file.getName(), Long.valueOf(file.length())});
            return cursor;
        } catch (FileNotFoundException e) {
            return new MatrixCursor(new String[] {"name", "bytes"});
        }
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
