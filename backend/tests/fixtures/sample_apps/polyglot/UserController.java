package com.phoenix.demo;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/java-users")
public class UserController {
    @GetMapping("/{id}")
    public String getUser(String id) {
        return id;
    }
}
