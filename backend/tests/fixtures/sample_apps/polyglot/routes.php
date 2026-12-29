<?php

use Illuminate\Support\Facades\Route;

class ItemController {
    public function index($limit = 10) {
        return [];
    }
}

Route::get('/api/php-items/{id}', [ItemController::class, 'index'])->middleware(['auth:sanctum', 'role:admin']);
