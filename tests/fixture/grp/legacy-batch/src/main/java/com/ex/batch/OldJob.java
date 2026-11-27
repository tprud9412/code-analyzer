package com.ex.batch;
public class OldJob {
    private Statement stmt;
    public void runQuery(String where) throws Exception {
        stmt.executeQuery("SELECT * FROM t WHERE " + where);
    }
}
