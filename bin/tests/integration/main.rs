#[macro_use]
mod zone_handler_battery;
mod forwarder;
mod in_memory;
mod named_h3_tests;
mod named_https_tests;
#[cfg(feature = "prometheus-metrics")]
mod named_metrics_tests;
mod named_quic_tests;
#[cfg(feature = "recursor")]
mod named_rfc_9539_tests;
mod named_rustls_tests;
mod named_test_rsa_dnssec;
mod named_tests;
mod server_harness;
mod sqlite_tests;
mod store_file_tests;
mod store_sqlite_tests;
mod txt_tests;
