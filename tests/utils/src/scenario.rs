// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A proxy configuration assembled from the parts a test cares about.
//!
//! Most suites need the same listener, catch-all route and single cluster,
//! and differ in a few keys. [`ProxyConfig`] writes the common part once, so
//! a test states only its endpoints and the YAML it is about.

use std::fmt::Write as _;

use praxis_core::config::Config;

use crate::{
    net::port::free_port,
    proxy::{ProxyGuard, start_proxy},
};

// -----------------------------------------------------------------------------
// ProxyConfig
// -----------------------------------------------------------------------------

/// One listener on a free loopback port routing every request to one
/// cluster named `backend`.
///
/// ```no_run
/// use praxis_test_utils::ProxyConfig;
///
/// let proxy = ProxyConfig::to([8080])
///     .cluster("retry_policy:\n  max_retries: 0")
///     .start();
/// assert!(!proxy.addr().is_empty());
/// ```
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    /// Extra keys of the cluster, already indented.
    cluster: String,

    /// Loopback ports of the cluster's endpoints.
    endpoints: Vec<u16>,

    /// The listener's port.
    port: u16,
}

impl ProxyConfig {
    /// A proxy whose cluster has the loopback `endpoints`, in order.
    pub fn to<Ports: IntoIterator<Item = u16>>(endpoints: Ports) -> Self {
        Self {
            cluster: String::new(),
            endpoints: endpoints.into_iter().collect(),
            port: free_port(),
        }
    }

    /// Add keys to the cluster, written as YAML at any indentation.
    #[must_use]
    pub fn cluster(mut self, yaml: &str) -> Self {
        self.cluster.push_str(&reindent(yaml, 12));
        self
    }

    /// The configuration as YAML.
    pub fn yaml(&self) -> String {
        let mut endpoints = String::new();
        for port in &self.endpoints {
            let _infallible = writeln!(endpoints, "              - \"127.0.0.1:{port}\"");
        }
        format!(
            r#"
listeners:
  - name: default
    address: "127.0.0.1:{port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: "backend"
      - filter: load_balancer
        clusters:
          - name: "backend"
            endpoints:
{endpoints}{cluster}insecure_options:
  allow_private_endpoints: true
"#,
            port = self.port,
            cluster = self.cluster,
        )
    }

    /// The parsed configuration.
    ///
    /// # Panics
    /// Panics when the assembled YAML is not a valid configuration.
    pub fn config(&self) -> Config {
        Config::from_yaml(&self.yaml()).unwrap_or_else(|error| panic!("invalid test config: {error}\n{}", self.yaml()))
    }

    /// Start a proxy with this configuration and wait for it to accept.
    ///
    /// # Panics
    /// Panics when the configuration is invalid or the proxy cannot start.
    pub fn start(&self) -> ProxyGuard {
        start_proxy(&self.config())
    }
}

/// Strip a fragment's common indentation and indent every line by `indent`.
fn reindent(fragment: &str, indent: usize) -> String {
    let lines: Vec<&str> = fragment.lines().filter(|line| !line.trim().is_empty()).collect();
    let common = lines
        .iter()
        .map(|line| line.len() - line.trim_start().len())
        .min()
        .unwrap_or(0);
    let mut out = String::new();
    for line in lines {
        let _infallible = writeln!(out, "{:indent$}{}", "", line.get(common..).unwrap_or(line));
    }
    out
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_are_placed_at_their_level_whatever_their_indentation() {
        for fragment in ["a:\n  b: 1", "\n      a:\n        b: 1\n"] {
            assert_eq!(reindent(fragment, 4), "    a:\n      b: 1\n", "{fragment:?}");
        }
        assert_eq!(reindent("", 4), "", "an empty fragment adds nothing");
    }

    #[test]
    fn the_assembled_yaml_is_a_valid_configuration() {
        let config = ProxyConfig::to([9, 10])
            .cluster("retry_policy:\n  max_retries: 0")
            .config();
        assert_eq!(config.listeners.len(), 1, "one listener");
    }
}
