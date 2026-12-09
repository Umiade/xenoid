package org.example.installsetprobe.feature;

import android.content.Context;

public final class FeatureProbe {
    private FeatureProbe() {}

    public static String readFeatureText(Context context) {
        return context.getResources().getString(R.string.feature_split_status);
    }
}
