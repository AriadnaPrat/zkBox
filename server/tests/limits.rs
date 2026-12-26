use server::limits::*;
use std::net::IpAddr;

#[test]
fn rate_limiter_counts_per_ip() {
    let limiter = RateLimiter::new(2);
    let a: IpAddr = "10.0.0.1".parse().unwrap();
    let b: IpAddr = "10.0.0.2".parse().unwrap();
    assert!(limiter.allow(a));
    assert!(limiter.allow(a));
    assert!(!limiter.allow(a));
    assert!(limiter.allow(b));
}

#[test]
fn ipv6_counts_per_64() {
    let limiter = RateLimiter::new(2);
    let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap(); // same /64
    let c: IpAddr = "2001:db8:1:3::1".parse().unwrap(); // another /64
    assert!(limiter.allow(a));
    assert!(limiter.allow(b));
    assert!(!limiter.allow(a));
    assert!(limiter.allow(c));
    // An IPv4-mapped address counts as the IPv4 address.
    let v4: IpAddr = "10.0.0.7".parse().unwrap();
    let mapped: IpAddr = "::ffff:10.0.0.7".parse().unwrap();
    assert!(limiter.allow(v4));
    assert!(limiter.allow(mapped));
    assert!(!limiter.allow(v4));
}

#[test]
fn zero_disables_the_rate_limit() {
    let limiter = RateLimiter::new(0);
    let a: IpAddr = "10.0.0.1".parse().unwrap();
    assert!((0..1000).all(|_| limiter.allow(a)));
}

#[test]
fn body_limit_fits_a_full_size_file() {
    let limits = Limits::default();
    assert!(limits.max_body_bytes() > limits.max_file_bytes / 3 * 4);
}
