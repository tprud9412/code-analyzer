package com.ex.b;

public class Helper {
    public void run(String s) throws Exception {
        Runtime.getRuntime().exec("tool-b " + s);
    }
}
