use super::make_source_core;
use crate::model::{DetectionCore, Verification};

pub(super) fn probe_infra_and_langs(
    window: &super::WindowView<'_>,
    w_bytes: &[u8],
) -> Option<DetectionCore> {
    // D programming language (.d)
    if window.contains("import std.")
        && (window.contains("void main(")
            || window.contains("int main(")
            || window.contains("writeln("))
    {
        return Some(make_source_core(
            "d",
            &["d", "di"],
            "sig.text.d",
            Verification::Structure,
        ));
    }

    // Caddyfile
    if window.contains("reverse_proxy ")
        && (w_bytes.contains(&b'{') || window.contains("encode ") || window.contains("file_server"))
    {
        return Some(make_source_core(
            "caddy",
            &["caddyfile"],
            "sig.text.caddy",
            Verification::Structure,
        ));
    }

    // HAProxy config (.cfg / haproxy.cfg)
    if window.contains("global\n")
        && window.contains("defaults\n")
        && (window.contains("frontend ")
            || window.contains("backend ")
            || window.contains("listen "))
    {
        return Some(make_source_core(
            "haproxy",
            &["cfg"],
            "sig.text.haproxy",
            Verification::Structure,
        ));
    }

    // systemd unit file (.service / .timer / .socket)
    if window.contains("[Unit]")
        && (window.contains("[Service]")
            || window.contains("[Timer]")
            || window.contains("[Socket]"))
        && (window.contains("ExecStart=") || window.contains("Description="))
    {
        return Some(make_source_core(
            "service",
            &["service", "timer", "socket"],
            "sig.text.systemd_unit",
            Verification::Structure,
        ));
    }

    // XDG Desktop Entry (.desktop)
    if window.contains("[Desktop Entry]") && window.contains("Type=") && window.contains("Name=") {
        return Some(make_source_core(
            "desktop",
            &["desktop"],
            "sig.text.desktop",
            Verification::Structure,
        ));
    }

    // AppleScript (.applescript / .scpt)
    if window.contains("tell application \"") && window.contains("end tell") {
        return Some(make_source_core(
            "applescript",
            &["applescript", "scpt"],
            "sig.text.applescript",
            Verification::Structure,
        ));
    }

    // Pug template (.pug / .jade)
    if window.trim_start().starts_with("doctype html") && !w_bytes.contains(&b'<') {
        return Some(make_source_core(
            "pug",
            &["pug", "jade"],
            "sig.text.pug",
            Verification::Structure,
        ));
    }

    // Handlebars (.hbs), Liquid (.liquid), Jinja2 (.j2 / .jinja), EJS (.ejs)
    if (window.contains("{{#if ") || window.contains("{{#each ")) && window.contains("{{/") {
        return Some(make_source_core(
            "hbs",
            &["hbs", "handlebars"],
            "sig.text.handlebars",
            Verification::Structure,
        ));
    }
    if (window.contains("{% endif %}") || window.contains("{% endfor %}")) && window.contains("{%")
    {
        return Some(make_source_core(
            "liquid",
            &["liquid"],
            "sig.text.liquid",
            Verification::Structure,
        ));
    }
    if (window.contains("{% block ")
        || window.contains("{% extends ")
        || window.contains("{% for "))
        && window.contains("%}")
    {
        return Some(make_source_core(
            "jinja",
            &["j2", "jinja", "jinja2"],
            "sig.text.jinja",
            Verification::Structure,
        ));
    }
    if (window.contains("<%=") || window.contains("<%-") || window.contains("<% "))
        && window.contains("%>")
    {
        return Some(make_source_core(
            "ejs",
            &["ejs"],
            "sig.text.ejs",
            Verification::Structure,
        ));
    }

    // Jenkinsfile
    if window.contains("pipeline {")
        && window.contains("agent ")
        && window.contains("stages {")
        && window.contains("stage(")
    {
        return Some(make_source_core(
            "jenkinsfile",
            &["jenkinsfile", "groovy"],
            "sig.text.jenkinsfile",
            Verification::Structure,
        ));
    }

    // Earthfile
    if window.contains("VERSION ")
        && window.contains("FROM ")
        && (window.contains("SAVE ARTIFACT")
            || window.contains("BUILD +")
            || window.contains("RUN "))
    {
        return Some(make_source_core(
            "earthfile",
            &["earthfile"],
            "sig.text.earthfile",
            Verification::Structure,
        ));
    }

    // Meson build (meson.build)
    if window.contains("project(")
        && (window.contains("executable(")
            || window.contains("dependency(")
            || window.contains("library("))
        && !w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "meson",
            &["build"],
            "sig.text.meson",
            Verification::Structure,
        ));
    }

    // Procfile
    if window.contains("web: ") && (window.contains("worker: ") || window.contains("release: ")) {
        return Some(make_source_core(
            "procfile",
            &["procfile"],
            "sig.text.procfile",
            Verification::Structure,
        ));
    }

    // Vagrantfile
    if window.contains("Vagrant.configure(") && window.contains("end") {
        return Some(make_source_core(
            "vagrantfile",
            &["vagrantfile"],
            "sig.text.vagrantfile",
            Verification::Structure,
        ));
    }

    // OpenSSH Client Config (ssh_config)
    if window.lines().any(|l| l.trim_start().starts_with("Host "))
        && (window.contains("HostName ")
            || window.contains("IdentityFile ")
            || window.contains("User "))
    {
        return Some(make_source_core(
            "ssh_config",
            &["config"],
            "sig.text.ssh_config",
            Verification::Structure,
        ));
    }

    // /etc/hosts
    if window.contains("127.0.0.1") && window.contains("localhost") {
        return Some(make_source_core(
            "hosts",
            &["hosts"],
            "sig.text.hosts",
            Verification::Structure,
        ));
    }

    // Crontab
    if (window.contains("* * * * *")
        || window.contains(" * * * ")
        || window.contains("@reboot ")
        || window.contains("@daily ")
        || window.contains("@hourly "))
        && window.contains('/')
    {
        return Some(make_source_core(
            "crontab",
            &["cron", "crontab"],
            "sig.text.crontab",
            Verification::Structure,
        ));
    }

    // Apache HTTP Server / .htaccess
    if window.contains("RewriteEngine ")
        || window.contains("RewriteRule ")
        || window.contains("<VirtualHost ")
        || window.contains("<Directory ")
    {
        return Some(make_source_core(
            "htaccess",
            &["htaccess", "conf"],
            "sig.text.apache",
            Verification::Structure,
        ));
    }

    // Ninja build (.ninja)
    if window.contains("rule ") && window.contains("command = ") && window.contains("build ") {
        return Some(make_source_core(
            "ninja",
            &["ninja"],
            "sig.text.ninja",
            Verification::Structure,
        ));
    }

    // HashiCorp Nomad (.nomad)
    if window.contains("job \"") && window.contains("group \"") && window.contains("task \"") {
        return Some(make_source_core(
            "nomad",
            &["nomad"],
            "sig.text.nomad",
            Verification::Structure,
        ));
    }

    // Apple Pkl (.pkl)
    if window.contains("amends \"")
        || (window.contains("module ") && window.contains("class ") && window.contains("= new "))
    {
        return Some(make_source_core(
            "pkl",
            &["pkl"],
            "sig.text.pkl",
            Verification::Structure,
        ));
    }

    // Elm (.elm)
    if window.contains("module ")
        && window.contains("exposing (")
        && (window.contains("import Html")
            || window.contains("import Browser")
            || window.contains("main ="))
    {
        return Some(make_source_core(
            "elm",
            &["elm"],
            "sig.text.elm",
            Verification::Structure,
        ));
    }

    // Vala (.vala)
    if (window.contains("using GLib;") || window.contains("public static int main("))
        && (window.contains("stdout.printf") || window.contains("print ("))
    {
        return Some(make_source_core(
            "vala",
            &["vala", "vapi"],
            "sig.text.vala",
            Verification::Structure,
        ));
    }

    // Fortran 90+ (.f90 / .f95)
    if window.contains("program ")
        && window.contains("implicit none")
        && window.contains("end program")
    {
        return Some(make_source_core(
            "f90",
            &["f90", "f95", "f03"],
            "sig.text.fortran",
            Verification::Structure,
        ));
    }

    // COBOL (.cob / .cbl)
    if window.contains("IDENTIFICATION DIVISION.") && window.contains("PROGRAM-ID.") {
        return Some(make_source_core(
            "cobol",
            &["cob", "cbl"],
            "sig.text.cobol",
            Verification::Structure,
        ));
    }

    // Ada (.adb / .ads)
    if window.contains("with Ada.") && window.contains("procedure ") && window.contains("begin") {
        return Some(make_source_core(
            "ada",
            &["adb", "ads", "ada"],
            "sig.text.ada",
            Verification::Structure,
        ));
    }

    // Pascal (.pas / .pp)
    if window.contains("program ")
        && window.contains("begin")
        && (window.contains("writeln(") || window.contains("WriteLn("))
        && window.contains("end.")
    {
        return Some(make_source_core(
            "pas",
            &["pas", "pp"],
            "sig.text.pascal",
            Verification::Structure,
        ));
    }

    // Scheme (.scm / .ss)
    if window.contains("(define (")
        && (window.contains("(lambda (") || window.contains("(let (") || window.contains("(cond "))
    {
        return Some(make_source_core(
            "scm",
            &["scm", "ss"],
            "sig.text.scheme",
            Verification::Structure,
        ));
    }

    // .gitmodules
    if window.contains("[submodule \"") && window.contains("path = ") && window.contains("url = ") {
        return Some(make_source_core(
            "gitmodules",
            &["gitmodules"],
            "sig.text.gitmodules",
            Verification::Structure,
        ));
    }

    // robots.txt
    if window.contains("User-agent:")
        && (window.contains("Disallow:")
            || window.contains("Allow:")
            || window.contains("Sitemap:"))
    {
        return Some(make_source_core(
            "robots",
            &["txt"],
            "sig.text.robots",
            Verification::Structure,
        ));
    }

    // .gitattributes
    if window.contains("text=auto")
        || (window.contains("filter=lfs") && window.contains("diff=lfs"))
    {
        return Some(make_source_core(
            "gitattributes",
            &["gitattributes"],
            "sig.text.gitattributes",
            Verification::Structure,
        ));
    }

    // CODEOWNERS
    if window
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with('#') && (t.starts_with("* ") || t.starts_with('/')) && t.contains(" @")
        })
        .count()
        >= 2
    {
        return Some(make_source_core(
            "codeowners",
            &["codeowners"],
            "sig.text.codeowners",
            Verification::Structure,
        ));
    }

    // .npmrc
    if window.contains("registry=https://") || window.contains("//registry.npmjs.org/:") {
        return Some(make_source_core(
            "npmrc",
            &["npmrc"],
            "sig.text.npmrc",
            Verification::Structure,
        ));
    }
    super::infra_configs::probe_infra_configs(window, w_bytes)
}
