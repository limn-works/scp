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
# slowest crate takes), or that ends in a crash and not in an ordinary error, runs once more on one
# thread. The job log then says so.
#
# It is Perl because a POSIX shell drops an environment variable whose name it could not
# assign, and cargo names a test's binaries in some: `CARGO_BIN_EXE_scp-node`. macOS and
# Linux runners both have this interpreter, and it starts in 2 ms.
use strict;
use warnings;
use POSIX ();

sub compile {
    my ($limit, @command) = @_;
    my $child = fork() // die "cannot fork: $!\n";
    if (!$child) {
        exec { $command[0] } @command or do {
            print STDERR "cannot run $command[0]: $!\n";
            POSIX::_exit(127);
        };
    }
    my $late = 0;
    local $SIG{ALRM} = sub { $late = 1; kill "KILL", $child };
    alarm $limit;
    # The alarm interrupts the first wait.
    until (waitpid($child, 0) == $child) { }
    alarm 0;
    return ($?, $late);
}

my $directory = $ENV{CARGO_MANIFEST_DIR} // "";
if (index("$directory/", "$ENV{GITHUB_WORKSPACE}/") == 0) {
    my $limit = $ENV{CI_RUSTC_THREADS_LIMIT} // 180;
    my ($status, $late) = do {
        local $ENV{RUSTC_BOOTSTRAP} = 1;
        compile($limit, @ARGV, "-Zthreads=$ENV{CI_RUSTC_THREADS}", "-Zallow-features=");
    };
    # rustc exits 1 after an error in the code and 101 after a panic of its own.
    my $crashed = ($status & 127) || ($status >> 8) == 101;
    exit($status >> 8) if !$late && !$crashed;
    my $what = $late ? "ran longer than $limit s" : "crashed";
    my $crate = $ENV{CARGO_CRATE_NAME} // $directory;
    print STDERR "::warning title=rustc-threads::rustc $what on $crate with $ENV{CI_RUSTC_THREADS} threads, so it runs again on one\n";
}
exec { $ARGV[0] } @ARGV or die "cannot run $ARGV[0]: $!\n";
