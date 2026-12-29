use super::make_source_core;
use crate::model::{DetectionCore, Verification};

pub(super) fn probe_infra_configs(
    window: &super::WindowView<'_>,
    w_bytes: &[u8],
) -> Option<DetectionCore> {
    // yarn.lock
    if window.contains("yarn lockfile v1") && window.contains("resolved \"") {
        return Some(make_source_core(
            "yarnlock",
            &["lock"],
            "sig.text.yarnlock",
            Verification::Structure,
        ));
    }

    // Gemfile
    if (window.contains("source 'https://rubygems.org'")
        || window.contains("source \"https://rubygems.org\""))
        && window.contains("gem ")
    {
        return Some(make_source_core(
            "gemfile",
            &["gemfile"],
            "sig.text.gemfile",
            Verification::Structure,
        ));
    }

    // CocoaPods Podfile
    if window.contains("platform :ios") && window.contains("target ") && window.contains("pod ") {
        return Some(make_source_core(
            "podfile",
            &["podfile"],
            "sig.text.podfile",
            Verification::Structure,
        ));
    }

    // Homebrew Brewfile
    if (window.contains("tap \"") || window.contains("brew \""))
        && (window.contains("brew \"") || window.contains("cask \""))
        && !w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "brewfile",
            &["brewfile"],
            "sig.text.brewfile",
            Verification::Structure,
        ));
    }

    // Haxe (.hx)
    if window.contains("class ")
        && window.contains("static function main(")
        && window.contains("trace(")
    {
        return Some(make_source_core(
            "hx",
            &["hx"],
            "sig.text.haxe",
            Verification::Structure,
        ));
    }

    // PRQL (.prql)
    if window.contains("from ")
        && window.contains("filter ")
        && (window.contains("derive ") || window.contains("select "))
        && !w_bytes.contains(&b';')
    {
        return Some(make_source_core(
            "prql",
            &["prql"],
            "sig.text.prql",
            Verification::Structure,
        ));
    }

    // udev rules (.rules)
    if window.contains("ACTION==\"") && window.contains("SUBSYSTEM==\"") {
        return Some(make_source_core(
            "udev",
            &["rules"],
            "sig.text.udev",
            Verification::Structure,
        ));
    }

    // nftables (.nft)
    if window.contains("table inet ")
        && window.contains("chain ")
        && (window.contains("type filter hook")
            || window.contains("accept")
            || window.contains("drop"))
    {
        return Some(make_source_core(
            "nft",
            &["nft", "conf"],
            "sig.text.nftables",
            Verification::Structure,
        ));
    }

    // iptables-save (.rules / .v4)
    if window.contains("*filter") && window.contains(":INPUT ") && window.contains("COMMIT") {
        return Some(make_source_core(
            "iptables",
            &["rules", "v4"],
            "sig.text.iptables",
            Verification::Structure,
        ));
    }

    // DNS Zone file (.zone)
    if window.contains("$TTL ") && window.contains("IN SOA ") && window.contains("IN NS ") {
        return Some(make_source_core(
            "zone",
            &["zone"],
            "sig.text.dns_zone",
            Verification::Structure,
        ));
    }

    // MediaWiki (.wiki / .mediawiki)
    if window.contains("== ")
        && window.contains(" ==")
        && window.contains("[[")
        && window.contains("]]")
        && window.contains("'''")
    {
        return Some(make_source_core(
            "mediawiki",
            &["wiki", "mediawiki"],
            "sig.text.mediawiki",
            Verification::Structure,
        ));
    }

    // Fennel (.fnl)
    if window.contains("(fn ")
        && (window.contains("(local ") || window.contains("(let "))
        && w_bytes.contains(&b')')
    {
        return Some(make_source_core(
            "fennel",
            &["fnl"],
            "sig.text.fennel",
            Verification::Structure,
        ));
    }

    // Hy (.hy)
    if window.contains("(import ") && window.contains("(defn ") && w_bytes.contains(&b')') {
        return Some(make_source_core(
            "hy",
            &["hy"],
            "sig.text.hy",
            Verification::Structure,
        ));
    }

    // LFE - Lisp Flavored Erlang (.lfe)
    if window.contains("(defmodule ") && window.contains("(export ") {
        return Some(make_source_core(
            "lfe",
            &["lfe"],
            "sig.text.lfe",
            Verification::Structure,
        ));
    }

    // Raku (.raku / .p6)
    if window.contains("use v6;") || (window.contains("my Int $") && window.contains("say ")) {
        return Some(make_source_core(
            "raku",
            &["raku", "rakumod", "p6"],
            "sig.text.raku",
            Verification::Structure,
        ));
    }

    // Crystal (.cr)
    if (window.contains("class ") || window.contains("struct "))
        && window.contains("property ")
        && window.contains("end")
        && !w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "cr",
            &["cr"],
            "sig.text.crystal",
            Verification::Structure,
        ));
    }

    // Fish shell (.fish)
    if window.contains("function ")
        && (window.contains("set -l ") || window.contains("set -gx ") || window.contains("set -U "))
        && window.contains("end")
    {
        return Some(make_source_core(
            "fish",
            &["fish"],
            "sig.text.fish",
            Verification::Structure,
        ));
    }

    // tmux.conf
    if window.contains("set -g ") && (window.contains("bind ") || window.contains("bind-key ")) {
        return Some(make_source_core(
            "tmux",
            &["conf"],
            "sig.text.tmux",
            Verification::Structure,
        ));
    }

    // .vimrc
    if window.contains("set nocompatible")
        || (window.contains("set number")
            && (window.contains("nnoremap ")
                || window.contains("inoremap ")
                || window.contains("autocmd ")))
    {
        return Some(make_source_core(
            "vimrc",
            &["vim", "vimrc"],
            "sig.text.vimrc",
            Verification::Structure,
        ));
    }

    // .gitconfig
    if window.contains("[user]") && window.contains("name =") && window.contains("email =") {
        return Some(make_source_core(
            "gitconfig",
            &["gitconfig"],
            "sig.text.gitconfig",
            Verification::Structure,
        ));
    }

    // sysctl.conf
    if (window.contains("net.ipv4.")
        || window.contains("net.core.")
        || window.contains("vm.swappiness"))
        && window.contains(" = ")
    {
        return Some(make_source_core(
            "sysctl",
            &["conf"],
            "sig.text.sysctl",
            Verification::Structure,
        ));
    }

    // resolv.conf
    if window.contains("nameserver ")
        && (window.contains("search ") || window.contains("domain ") || window.contains("options "))
    {
        return Some(make_source_core(
            "resolv",
            &["conf"],
            "sig.text.resolv",
            Verification::Structure,
        ));
    }

    // Circom ZK circuits (.circom)
    if window.contains("pragma circom ")
        && window.contains("template ")
        && window.contains("signal ")
    {
        return Some(make_source_core(
            "circom",
            &["circom"],
            "sig.text.circom",
            Verification::Structure,
        ));
    }

    // InfluxDB Flux (.flux)
    if window.contains("from(bucket:")
        && window.contains("|> range(")
        && window.contains("|> filter(")
    {
        return Some(make_source_core(
            "flux",
            &["flux"],
            "sig.text.flux",
            Verification::Structure,
        ));
    }

    // Azure Kusto Query Language (.kql / .csl)
    if window.contains("| where ")
        && (window.contains("| summarize ") || window.contains("| project "))
        && !window.contains("def ")
        && !w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "kql",
            &["kql", "csl"],
            "sig.text.kql",
            Verification::Structure,
        ));
    }

    // /etc/fstab
    if (window.contains("UUID=") || window.contains("/dev/"))
        && (window.contains("ext4")
            || window.contains("xfs")
            || window.contains("btrfs")
            || window.contains("swap")
            || window.contains("tmpfs"))
        && window.contains("defaults")
    {
        return Some(make_source_core(
            "fstab",
            &["fstab"],
            "sig.text.fstab",
            Verification::Structure,
        ));
    }

    // Textile markup (.textile)
    if window.contains("h1. ")
        && (window.contains("h2. ") || window.contains("\n* ") || window.contains("\n# "))
    {
        return Some(make_source_core(
            "textile",
            &["textile"],
            "sig.text.textile",
            Verification::Structure,
        ));
    }

    // CoffeeScript (.coffee)
    if window.contains("->")
        && window.contains("console.log ")
        && !w_bytes.contains(&b'{')
        && !w_bytes.contains(&b';')
    {
        return Some(make_source_core(
            "coffee",
            &["coffee"],
            "sig.text.coffeescript",
            Verification::Structure,
        ));
    }

    // Expect script (.exp)
    if window.contains("spawn ") && window.contains("expect ") && window.contains("send ") {
        return Some(make_source_core(
            "expect",
            &["exp"],
            "sig.text.expect",
            Verification::Structure,
        ));
    }

    // GNU Automake (Makefile.am)
    if (window.contains("bin_PROGRAMS")
        || window.contains("lib_LTLIBRARIES")
        || window.contains("SUBDIRS ="))
        && window.contains('_')
    {
        return Some(make_source_core(
            "automake",
            &["am"],
            "sig.text.automake",
            Verification::Structure,
        ));
    }
    None
}
