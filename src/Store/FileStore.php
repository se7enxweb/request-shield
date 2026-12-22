<?php
/**
 * This file is part of cjw-network/request-shield.
 *
 * @copyright Copyright (C) 2026 JAC Systeme GmbH, CJW Network
 * @license MIT, see LICENSE
 */

declare(strict_types=1);

namespace CjwNetwork\RequestShield\Store;

/**
 * Counters in files, for hosting without APCu.
 *
 * A request appends one byte to the file of its key and window; the file's
 * size is the count. An O_APPEND write of one byte is atomic, so neither a
 * lock nor a read-modify-write is needed, and concurrent PHP processes never
 * lose a count. Files of past windows are removed by a small sweep that runs
 * on a fraction of the requests.
 */
final class FileStore implements Store
{
    public function __construct(
        private string $dir,
        private float $sweepChance = 0.001,
        private int $sweepBudget = 500,
    ) {
    }

    public function hit(string $key, int $window, float $now): float
    {
        [$slot, $weight] = SlidingWindow::position($window, $now);
        $file = $this->path($key, $window, $slot);
        $fh = @fopen($file, 'ab');
        // The directory is missing on the first hits. Processes creating it at
        // the same moment can make a recursive mkdir() fail in one of them (a
        // parent appeared in between) -- so try again a few times, or that hit
        // would not be counted.
        for ($try = 0; $fh === false && $try < 3; $try++) {
            \CjwNetwork\RequestShield\Files::dir(dirname($file));
            $fh = @fopen($file, 'ab');
        }
        if ($fh === false) {
            return 0.0;     // cannot count: never stop a request for it
        }
        fwrite($fh, "\n");
        $stat = fstat($fh);
        fclose($fh);
        $current = $stat === false ? 1 : (int) $stat['size'];
        if ($this->sweepChance > 0 && mt_rand() / mt_getrandmax() < $this->sweepChance) {
            $this->sweep($now);
        }
        return SlidingWindow::estimate($current, $this->size($this->path($key, $window, $slot - 1)), $weight);
    }

    public function reset(string $key, int $window, float $now): void
    {
        [$slot] = SlidingWindow::position($window, $now);
        @unlink($this->path($key, $window, $slot));
        @unlink($this->path($key, $window, $slot - 1));
    }

    public function peek(string $key, int $window, float $now): float
    {
        [$slot, $weight] = SlidingWindow::position($window, $now);
        return SlidingWindow::estimate(
            $this->size($this->path($key, $window, $slot)),
            $this->size($this->path($key, $window, $slot - 1)),
            $weight
        );
    }

    /**
     * A mark is a small file holding its end; written whole (a temporary file,
     * then renamed), so a reader never sees half of one. Read on every request
     * while bans are on: one failed open when there is none.
     */
    public function mark(string $key, int $until, float $now): void
    {
        $file = $this->markPath($key);
        if ($until <= $now) {
            @unlink($file);
            return;
        }
        // The key after the time, for marks(): the file name is only its hash. The key holds an
        // address: file-mode, as the log.
        \CjwNetwork\RequestShield\Files::write($file, $until . "\n" . $key);
    }

    public function marked(string $key, float $now): int
    {
        $file = $this->markPath($key);
        // Nearly always asked for an address nobody banned: a stat is far
        // cheaper than a failed open (whose warning PHP builds, then drops).
        clearstatcache(false, $file);
        if (!is_file($file)) {
            return 0;
        }
        $until = (int) @file_get_contents($file);
        if ($until > $now) {
            return $until;
        }
        if ($until > 0) {
            @unlink($file);                 // over: gone
        }
        return 0;
    }

    public function marks(string $prefix, float $now): array
    {
        $out = [];
        foreach (glob($this->dir . '/*/*.m', GLOB_NOSORT) ?: [] as $file) {
            $text = (string) @file_get_contents($file);
            $nl = strpos($text, "\n");
            $until = (int) $text;
            if ($nl === false || $until <= $now) {
                if ($until > 0 && $until <= $now) {
                    @unlink($file);                 // over: gone
                }
                continue;
            }
            $key = substr($text, $nl + 1);
            if (strncmp($key, $prefix, strlen($prefix)) === 0) {
                $out[$key] = $until;
            }
        }
        return $out;
    }

    private function markPath(string $key): string
    {
        $hash = substr(hash('sha256', 'mark:' . $key), 0, 24);
        return $this->dir . '/' . substr($hash, 0, 2) . '/' . $hash . '.m';
    }

    /**
     * Removes counter files whose window ended more than one window ago, from one
     * subdirectory picked at random. A sweep reads one small directory and stops
     * after sweepBudget removals or four times as many names read: it never lists
     * the whole store (a glob of every file walked millions of names once the store
     * had grown, on the request path).
     */
    public function sweep(float $now): int
    {
        return $this->sweepDir(sprintf('%s/%02x', $this->dir, mt_rand(0, 255)), $now, $this->sweepBudget, $this->sweepBudget * 4);
    }

    /**
     * Removes every expired counter file of the store, one subdirectory after the
     * other. For a command line or a cronjob, never the request path. $pause is
     * called after each subdirectory with the count so far and the subdirectory's
     * number (0-255); when it returns false the prune stops there.
     */
    public function prune(float $now, ?callable $pause = null): int
    {
        $removed = 0;
        for ($i = 0; $i < 256; $i++) {
            $removed += $this->sweepDir(sprintf('%s/%02x', $this->dir, $i), $now, PHP_INT_MAX, PHP_INT_MAX);
            if ($pause !== null && $pause($removed, $i) === false) {
                break;
            }
        }
        return $removed;
    }

    private function sweepDir(string $dir, float $now, int $budget, int $reads): int
    {
        $dh = @opendir($dir);
        if ($dh === false) {
            return 0;
        }
        $removed = 0;
        $seen = 0;
        while ($removed < $budget && $seen < $reads && ($name = readdir($dh)) !== false) {
            $seen++;
            // <window>-<slot>-<hash>.c
            if (preg_match('#^(\d+)-(\d+)-[0-9a-f]+\.c$#', $name, $m)
                && ((int) $m[2] + 2) * (int) $m[1] < $now && @unlink($dir . '/' . $name)) {
                $removed++;
            }
        }
        closedir($dh);
        return $removed;
    }

    private function path(string $key, int $window, int $slot): string
    {
        $hash = substr(hash('sha256', $key), 0, 24);
        return $this->dir . '/' . substr($hash, 0, 2) . '/' . $window . '-' . $slot . '-' . $hash . '.c';
    }

    private function size(string $file): int
    {
        clearstatcache(false, $file);
        $size = @filesize($file);
        return $size === false ? 0 : $size;
    }
}
