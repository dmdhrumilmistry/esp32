idf_component_register(SRCS "main.c" "gk_press.c" "gk_text.c" "gk_key.c" "gk_ask.c" "gk_net.c" "gk_web.c"
                       INCLUDE_DIRS "." EMBED_TXTFILES "www/index.html"
                       REQUIRES esp_wifi esp_eth esp_netif esp_event esp_http_server esp_timer nvs_flash mbedtls json driver
                                bootloader_support)
