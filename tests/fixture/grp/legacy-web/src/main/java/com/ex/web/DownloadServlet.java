package com.ex.web;

public class DownloadServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String f = req.getParameter("f");
        FileInputStream in = new FileInputStream("/files/" + f);
    }
}
