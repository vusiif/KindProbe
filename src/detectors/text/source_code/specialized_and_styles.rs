use super::make_source_core;
use crate::model::{DetectionCore, Verification};

pub(super) fn probe_specialized_and_styles(
    window: &super::WindowView<'_>,
    w_bytes: &[u8],
) -> Option<DetectionCore> {
    // GNU Autoconf (configure.ac)
    if window.contains("AC_INIT(") && (window.contains("AC_OUTPUT") || window.contains("AC_PROG_"))
    {
        return Some(make_source_core(
            "autoconf",
            &["ac"],
            "sig.text.autoconf",
            Verification::Structure,
        ));
    }

    // Supervisor config (supervisord.conf)
    if window.contains("[program:") && window.contains("command=") {
        return Some(make_source_core(
            "supervisor",
            &["conf"],
            "sig.text.supervisor",
            Verification::Structure,
        ));
    }

    // logrotate config
    if (window.contains("daily") || window.contains("weekly") || window.contains("monthly"))
        && window.contains("rotate ")
        && window.contains("compress")
        && w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "logrotate",
            &["conf"],
            "sig.text.logrotate",
            Verification::Structure,
        ));
    }

    // Grafana Alloy (.alloy)
    if window.contains("prometheus.scrape \"") && window.contains("forward_to =") {
        return Some(make_source_core(
            "alloy",
            &["alloy"],
            "sig.text.alloy",
            Verification::Structure,
        ));
    }

    // Mozilla Project Fluent (.ftl)
    if window.contains(" = ")
        && window.contains("{$")
        && window.contains('}')
        && !w_bytes.contains(&b';')
    {
        return Some(make_source_core(
            "ftl",
            &["ftl"],
            "sig.text.fluent",
            Verification::Structure,
        ));
    }

    // Flatpak Reference (.flatpakref)
    if window.contains("[Flatpak Ref]") && window.contains("Url=") {
        return Some(make_source_core(
            "flatpakref",
            &["flatpakref"],
            "sig.text.flatpakref",
            Verification::Structure,
        ));
    }

    // GNU gettext PO/POT (.po / .pot)
    if window.contains("msgid \"") && window.contains("msgstr \"") {
        return Some(make_source_core(
            "po",
            &["po", "pot"],
            "sig.text.gettext_po",
            Verification::Structure,
        ));
    }

    // SPICE circuit netlist (.cir / .sp)
    if (window.contains(".subckt ") && window.contains(".ends"))
        || (window.contains(".tran ") && window.contains(".end"))
    {
        return Some(make_source_core(
            "spice",
            &["cir", "sp", "ckt"],
            "sig.text.spice",
            Verification::Structure,
        ));
    }

    // CNC / 3D Printer G-code (.gcode / .nc)
    if (window.contains("G0 ") || window.contains("G1 ") || window.contains("G28"))
        && (window.contains("M104") || window.contains("M109") || window.contains("G90"))
    {
        return Some(make_source_core(
            "gcode",
            &["gcode", "nc"],
            "sig.text.gcode",
            Verification::Structure,
        ));
    }

    // Buck2 build file (BUCK)
    if (window.contains("rust_library(")
        || window.contains("cxx_binary(")
        || window.contains("python_binary("))
        && window.contains("deps = [")
        && !window.contains("load(")
    {
        return Some(make_source_core(
            "buck",
            &["buck"],
            "sig.text.buck",
            Verification::Structure,
        ));
    }

    // Modelica (.mo)
    if window.contains("model ")
        && window.contains("equation")
        && window.contains("end ")
        && !w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "modelica",
            &["mo"],
            "sig.text.modelica",
            Verification::Structure,
        ));
    }

    // sudoers rules
    if window.contains("ALL=(ALL") && (window.contains("NOPASSWD:") || window.contains(" ALL")) {
        return Some(make_source_core(
            "sudoers",
            &["sudoers"],
            "sig.text.sudoers",
            Verification::Structure,
        ));
    }

    // OpenSCAD (.scad)
    if window.contains("module ")
        && (window.contains("cube(")
            || window.contains("cylinder(")
            || window.contains("difference(")
            || window.contains("union("))
        && w_bytes.contains(&b'{')
        && w_bytes.contains(&b';')
    {
        return Some(make_source_core(
            "scad",
            &["scad"],
            "sig.text.openscad",
            Verification::Structure,
        ));
    }

    // GNU Linker Script (.ld / .lds)
    if window.contains("SECTIONS")
        && (window.contains("ENTRY(") || window.contains(".text :") || window.contains("KEEP("))
        && w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "lds",
            &["ld", "lds"],
            "sig.text.linker_script",
            Verification::Structure,
        ));
    }

    // Linux Device Tree Source (.dts / .dtsi)
    if window.contains("/dts-v1/;")
        || (window.contains("compatible = \"")
            && window.contains("reg = <")
            && window.contains("};"))
    {
        return Some(make_source_core(
            "dts_src",
            &["dts", "dtsi"],
            "sig.text.devicetree",
            Verification::Structure,
        ));
    }

    // Puppet manifest (.pp)
    if (window.contains("package {") || window.contains("service {") || window.contains("file {"))
        && window.contains("ensure =>")
    {
        return Some(make_source_core(
            "puppet",
            &["pp"],
            "sig.text.puppet",
            Verification::Structure,
        ));
    }

    // MATLAB / Octave (.m)
    if window.contains("function [") && window.contains("] = ") && window.contains("end") {
        return Some(make_source_core(
            "matlab",
            &["m"],
            "sig.text.matlab",
            Verification::Structure,
        ));
    }

    // Slint UI (.slint)
    if window.contains("export component ")
        && (window.contains("inherits Window")
            || window.contains("Text {")
            || window.contains("in-out property"))
    {
        return Some(make_source_core(
            "slint",
            &["slint"],
            "sig.text.slint",
            Verification::Structure,
        ));
    }

    // Qt QML (.qml)
    if window.contains("import QtQuick")
        && (window.contains("Rectangle {")
            || window.contains("Window {")
            || window.contains("Item {")
            || window.contains("ApplicationWindow {"))
    {
        return Some(make_source_core(
            "qml",
            &["qml"],
            "sig.text.qml",
            Verification::Structure,
        ));
    }

    // CUE configuration (.cue)
    if window.contains("package ")
        && window.contains('#')
        && window.contains(": {")
        && (window.contains("string") || window.contains("int") || window.contains("bool"))
    {
        return Some(make_source_core(
            "cuelang",
            &["cue"],
            "sig.text.cue",
            Verification::Structure,
        ));
    }

    // Smalltalk (.st)
    if window.contains("Object subclass:") && window.contains("instanceVariableNames:") {
        return Some(make_source_core(
            "smalltalk",
            &["st"],
            "sig.text.smalltalk",
            Verification::Structure,
        ));
    }

    // Prolog (.pro / .P)
    if window.contains(":-")
        && window.contains(").")
        && window.contains("?-")
        && !window.contains("use strict")
    {
        return Some(make_source_core(
            "prolog",
            &["pro", "P"],
            "sig.text.prolog",
            Verification::Structure,
        ));
    }

    // WebIDL / OMG IDL (.idl / .webidl)
    if (window.contains("interface ")
        && (window.contains("readonly attribute")
            || window.contains("DOMString")
            || window.contains("Promise<")))
        || (window.contains("module ") && window.contains("interface ") && window.contains("};"))
    {
        return Some(make_source_core(
            "idl",
            &["idl", "webidl"],
            "sig.text.idl",
            Verification::Structure,
        ));
    }

    // SAS script (.sas)
    if window.contains("data ") && window.contains("set ") && window.contains("run;") {
        return Some(make_source_core(
            "sas_script",
            &["sas"],
            "sig.text.sas",
            Verification::Structure,
        ));
    }

    // Aleo Leo (.leo)
    if window.contains("program ") && window.contains(".aleo") && window.contains("transition ") {
        return Some(make_source_core(
            "leo",
            &["leo"],
            "sig.text.leo",
            Verification::Structure,
        ));
    }

    // Valve VDF / Steam ACF (.vdf / .acf)
    if (window.contains("\"AppState\"") || window.contains("\"InstallConfigStore\""))
        && (window.contains("\"appid\"") || window.contains("\"Software\""))
        && w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "vdf",
            &["vdf", "acf"],
            "sig.text.vdf",
            Verification::Structure,
        ));
    }

    // Wolfram Mathematica Notebook (.nb)
    if window.contains("Notebook[{") && window.contains("Cell[") {
        return Some(make_source_core(
            "nb",
            &["nb"],
            "sig.text.mathematica_nb",
            Verification::Structure,
        ));
    }

    // Eiffel (.e)
    if window.contains("class ")
        && window.contains("feature")
        && window.contains("end")
        && !w_bytes.contains(&b'{')
    {
        return Some(make_source_core(
            "eiffel",
            &["e"],
            "sig.text.eiffel",
            Verification::Structure,
        ));
    }

    // .netrc
    if window.contains("machine ") && window.contains("login ") && window.contains("password ") {
        return Some(make_source_core(
            "netrc",
            &["netrc"],
            "sig.text.netrc",
            Verification::Structure,
        ));
    }

    // MySQL my.cnf
    if window.contains("[mysqld]")
        && (window.contains("datadir") || window.contains("port") || window.contains("socket"))
    {
        return Some(make_source_core(
            "my_cnf",
            &["cnf"],
            "sig.text.my_cnf",
            Verification::Structure,
        ));
    }

    // php.ini
    if window.contains("[PHP]")
        && (window.contains("engine")
            || window.contains("memory_limit")
            || window.contains("display_errors"))
    {
        return Some(make_source_core(
            "php_ini",
            &["ini"],
            "sig.text.php_ini",
            Verification::Structure,
        ));
    }

    // Emacs Lisp (.el)
    if window.contains("(defun ")
        && (window.contains("(interactive")
            || window.contains("(require '")
            || window.contains("(setq "))
    {
        return Some(make_source_core(
            "elisp",
            &["el", "elc"],
            "sig.text.elisp",
            Verification::Structure,
        ));
    }
    super::specialized_extra::probe_specialized_extra(window, w_bytes)
}
