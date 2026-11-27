<?php
namespace App\Http;

use App\A\Runner;

class LabController {
    public function __construct(private Runner $runner) {}
    public function go($x) { $this->runner->go($x); }
}
