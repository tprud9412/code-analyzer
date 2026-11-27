package com.ex.order;

@RestController
@RequestMapping("/orders/report")
public class ReportController {
    @Autowired
    private CommonDao commonDao;

    @GetMapping("/by-status")
    public Object byStatus(@RequestParam String status) {
        return commonDao.runSql("SELECT * FROM orders WHERE status = '" + status + "'");
    }

    @GetMapping("/by-user")
    public Object byUser(@RequestParam String user) {
        return commonDao.runSql("SELECT * FROM orders WHERE user_id = '" + user + "'");
    }
}
