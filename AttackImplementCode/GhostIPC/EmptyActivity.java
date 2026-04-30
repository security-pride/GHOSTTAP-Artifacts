package com.poctest;

import android.app.Activity;
import android.app.PictureInPictureParams;
import android.os.Bundle;

public class EmptyActivity extends Activity {
    @Override
    protected void onResume() {
        super.onResume();
        System.out.println("PAYLOAD EmptyAct onResume");
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        System.out.println("PAYLOAD EmptyAct onCreate");
    }
}
