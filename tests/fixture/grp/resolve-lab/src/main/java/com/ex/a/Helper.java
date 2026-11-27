package com.ex.a;

public class Helper {
    public void run(String s) throws Exception {
        Runtime.getRuntime().exec("tool-a " + s);
    }
}
