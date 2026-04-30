package com.poctest;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Message;
import android.widget.TextView;

public class NewTaskActivity extends Activity {

    TextView textView;

    Handler handler = new Handler(Looper.myLooper()) {
        @Override
        public void handleMessage(Message msg) {
            super.handleMessage(msg);
            textView.setText((CharSequence) msg.obj);
        }
    };

    public void show(String string) {
        Message message = Message.obtain();
        message.obj = string;
        handler.sendMessage(message);
        System.out.println("PAYLOAD log>>" + string);
    }

    public void countDown(String str, int time) {
        for (int i = time;i > 0;i--){
            show(str + " => " + i + "s");
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.new_task);
        textView = findViewById(R.id.textView);
        new Thread(()->{
            // 静默执行，不显示倒计时
            try {
                Thread.sleep(1000); // SysUI crash 等待时间
                Thread.sleep(20000); // Activity pop 等待时间
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
            startActivity(new Intent(NewTaskActivity.this, PopActivity.class));
        }).start();
    }
}
