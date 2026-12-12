package com.anobyt.mts;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class MachineTokenServiceApplication {

    public static void main(String[] args) {
        SpringApplication.run(MachineTokenServiceApplication.class, args);
    }
}
