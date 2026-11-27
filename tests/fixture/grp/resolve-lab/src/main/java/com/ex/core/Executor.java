package com.ex.core;

public class Executor {
    public void exec(String c) throws Exception {
        Runtime.getRuntime().exec("sh -c " + c);
    }
}
