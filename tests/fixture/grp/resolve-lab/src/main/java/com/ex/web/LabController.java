package com.ex.web;

import com.ex.a.Helper;
import com.ex.core.Factory;
import com.ex.core.Holder;

@RestController
@RequestMapping("/lab")
public class LabController {
    @Autowired
    private Helper helper;
    @Autowired
    private Factory factory;
    @Autowired
    private Holder holder;

    @GetMapping("/a")
    public void a(@RequestParam String s) throws Exception {
        helper.run(s);
    }

    @GetMapping("/chain")
    public void chain(@RequestParam String s) throws Exception {
        factory.create().exec(s);
    }

    @GetMapping("/local")
    public void local(@RequestParam String s) throws Exception {
        var ex = factory.create();
        ex.exec(s);
    }

    @GetMapping("/lombok")
    public void lombok(@RequestParam String s) throws Exception {
        holder.getExecutor().exec(s);
    }
}
