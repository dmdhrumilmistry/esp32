if(CONFIG_SNIFFER_EMULATOR)
    set(radio "radio_emulator.c")
else()
    set(radio "radio.c")
endif()
idf_component_register(SRCS "main.c" "link.c" ${radio} INCLUDE_DIRS "."
                       REQUIRES esp_wifi bt esp_event esp_timer esp_ringbuf nvs_flash driver)
