<?php
class Admin extends CI_Controller {
    public function export($file) {
        $path = "/data/" . $file;
        readfile($path);
    }
    public function ping() { system("ping -c 1 127.0.0.1"); }
}
