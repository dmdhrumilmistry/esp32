idf_component_register(
    SRCS "main.c"
         "sn_frames.c" "sn_detect.c" "sn_devices.c" "sn_alertq.c" "sn_mcp.c"
         "sn_store.c" "sn_log.c" "sn_net.c" "sn_guard.c" "sn_honeypot.c"
         "sn_alert.c" "sn_auth.c" "sn_report.c" "sn_web.c"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "www/index.html"
    REQUIRES esp_wifi esp_eth esp_netif esp_event esp_http_server esp_http_client esp_timer
             nvs_flash mbedtls lwip json driver esp-tls bootloader_support)
