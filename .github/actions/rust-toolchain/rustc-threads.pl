#!/usr/bin/perl
# The program cargo runs in place of rustc and clippy-driver in a workflow that sets
# CI_RUSTC_THREADS; `use-rustc-threads.sh` beside this file makes it so. It takes the
# compiler and its arguments.
#
# rustc parses, type-checks and borrow-checks a crate on one thread unless `-Zthreads`
# gives it more, and our crates form a chain in which little else can compile meanwhile.
# On 4 cores, rustc 1.98.0 and 4 threads, an edit to scp-protocol rebuilt that crate's
# unit tests in 47 s instead of 64 s and ran clippy over it in 30 s instead of 46 s.
#
# `-Z` needs RUSTC_BOOTSTRAP=1 on a stable compiler, which would also let a crate enable a
# feature that stable refuses everywhere else. `-Zallow-features=` with an empty list
# refuses every one, so a crate that compiles here compiles without this script.
#
# Only a crate of this checkout gets the threads. Crates cargo downloaded compile many at
# once already, come out of a cache in most runs, and may name features themselves. Cargo
# hashes neither this program nor its effect into a unit's fingerprint, so a unit compiled
# with it and one compiled without it stand in for each other.
#
# The threads are an unfinished part of rustc, which can deadlock or crash on them. A compile
# that runs longer than CI_RUSTC_THREADS_LIMIT seconds (default 180, over twice what our
# slowest crate takes), or that ends in a crash and not in an ordinary error, runs once more
# on one thread. The job log then says so. The second run keeps the other flags, because
# `-Zallow-features=` is part of the crate's hash, and a dependent may already have been
# compiled against the first run's metadata. It also leaves out each notice of a finished
# file that the first run sent, because cargo stops with a panic on a second one.
#
# It is Perl because a POSIX shell drops an environment variable whose name it could not
# assign, and cargo names a test's binaries in some: `CARGO_BIN_EXE_scp-node`. macOS and
# Linux runners both have this interpreter, and it starts in 2 ms.
use strict;
use warnings;
use POSIX ();

# The files rustc has told cargo are ready.
my %announced;

sub compile {
    my ($limit, @command) = @_;
    pipe(my $output, my $input) or die "cannot open a pipe: $!\n";
    my $child = fork() // die "cannot fork: $!\n";
    if (!$child) {
        # A group of its own, so that the alarm also ends a linker rustc started.
        setpgrp(0, 0);
        open(STDERR, ">&", $input) or POSIX::_exit(127);
        exec { $command[0] } @command or do {
            print STDERR "cannot run $command[0]: $!\n";
            POSIX::_exit(127);
        };
    }
    close $input;
    my $late = 0;
    local $SIG{ALRM} = sub { $late = 1; kill "KILL", -$child };
    alarm $limit if $limit;
    while (my $line = <$output>) {
        next if $line =~ /^\{"\$message_type":"artifact"/ && $announced{$line}++;
        print STDERR $line;
    }
    until (waitpid($child, 0) == $child) { }
    alarm 0;
    return ($?, $late);
}

my $directory = $ENV{CARGO_MANIFEST_DIR} // "";
# Our dev profile turns debug info off, so cargo has rustc run `strip` on every program it
# links. On a Mac that is a process of its own, and scp-transport's tests rebuilt about 3 s
# faster without it. Neither cargo nor rustc hashes the flag.
if (($ENV{RUNNER_OS} // "") eq "macOS") {
    for my $at (reverse 1 .. $#ARGV) {
        splice(@ARGV, $at - 1, 2) if $ARGV[$at - 1] eq "-C" && $ARGV[$at] eq "strip=debuginfo";
    }
}
if (index("$directory/", "$ENV{GITHUB_WORKSPACE}/") == 0) {
    my $limit = $ENV{CI_RUSTC_THREADS_LIMIT} // 180;
    $ENV{RUSTC_BOOTSTRAP} = 1;
    my ($status, $late) = compile($limit, @ARGV, "-Zallow-features=", "-Zthreads=$ENV{CI_RUSTC_THREADS}");
    # rustc exits 1 after an error in the code and 101 after a panic of its own.
    if ($late || ($status & 127) || ($status >> 8) == 101) {
        my $what = $late ? "ran longer than $limit s" : "crashed";
        my $crate = $ENV{CARGO_CRATE_NAME} // $directory;
        print STDERR "::warning title=rustc-threads::rustc $what on $crate with $ENV{CI_RUSTC_THREADS} threads, so it runs again on one\n";
        ($status) = compile(0, @ARGV, "-Zallow-features=", "-Zthreads=1");
    }
    exit(($status & 127) ? 128 + ($status & 127) : $status >> 8);
}
exec { $ARGV[0] } @ARGV or die "cannot run $ARGV[0]: $!\n";
