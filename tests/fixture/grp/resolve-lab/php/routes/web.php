<?php
use App\Http\LabController;
Route::get('/lab/php', [LabController::class, 'go']);
