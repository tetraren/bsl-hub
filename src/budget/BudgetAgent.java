import com.sun.management.GarbageCollectionNotificationInfo;
import com.sun.management.GcInfo;
import java.lang.management.*;
import java.nio.file.*;
import java.util.*;
import javax.management.NotificationEmitter;
import javax.management.openmbean.CompositeData;

// Loaded by the stock analyzer JVM. No network listener or code instrumentation.
public final class BudgetAgent {
    private static final String generation = UUID.randomUUID().toString();
    private static volatile long[] reclaimed = {0, 0};
    private static final Path root = Path.of("/sys/fs/cgroup");

    public static void premain(String target) {
        var heapPools = new HashSet<String>();
        for (var pool : ManagementFactory.getMemoryPoolMXBeans())
            if (pool.getType() == MemoryType.HEAP) heapPools.add(pool.getName());
        for (var bean : ManagementFactory.getGarbageCollectorMXBeans()) {
            if (!(bean instanceof NotificationEmitter emitter)) continue;
            emitter.addNotificationListener((event, ignored) -> {
                if (!GarbageCollectionNotificationInfo.GARBAGE_COLLECTION_NOTIFICATION.equals(event.getType())) return;
                GcInfo gc = GarbageCollectionNotificationInfo.from((CompositeData)event.getUserData()).getGcInfo();
                long[] before = totals(gc.getMemoryUsageBeforeGc(), heapPools);
                long[] after = totals(gc.getMemoryUsageAfterGc(), heapPools);
                reclaimed = new long[]{before[0] - Math.max(0, before[1] - after[1]), after[1]};
            }, null, null);
        }
        var worker = new Thread(() -> {
            boolean reported = false;
            while (!Thread.currentThread().isInterrupted()) {
                try {
                    publish(Path.of(target));
                    reported = false;
                } catch (Exception ex) {
                    if (!reported) System.err.println("BSL memory sample unavailable: " + ex);
                    reported = true;
                }
                try { Thread.sleep(500); }
                catch (InterruptedException stop) { return; }
            }
        }, "BSL memory sampler");
        worker.setDaemon(true);
        worker.start();
    }

    private static long[] totals(Map<String,MemoryUsage> usage, Set<String> names) {
        long used = 0, committed = 0;
        for (String name : names) {
            MemoryUsage pool = usage.get(name);
            if (pool != null) { used += pool.getUsed(); committed += pool.getCommitted(); }
        }
        return new long[]{used, committed};
    }

    private static long limit(Path file) throws Exception {
        String value = Files.readString(file).trim();
        return value.equals("max") ? Long.MAX_VALUE : Long.parseLong(value);
    }

    private static void publish(Path file) throws Exception {
        String membership = Files.readAllLines(Path.of("/proc/self/cgroup")).stream()
            .filter(x -> x.startsWith("0::/")).findFirst().orElseThrow();
        Path leaf = root.resolve(membership.substring(4)).normalize();
        if (!leaf.startsWith(root)) throw new IllegalStateException("unsupported cgroup namespace");
        long current = limit(leaf.resolve("memory.current"));
        long cap = Long.MAX_VALUE, free = Long.MAX_VALUE, cpuMillis = Long.MAX_VALUE;
        for (Path dir = leaf; dir.startsWith(root); dir = dir.getParent()) {
            // The top-level cgroup on a host may have no controller limits.
            if (Files.exists(dir.resolve("memory.max"))) {
                long localCap = Math.min(limit(dir.resolve("memory.max")), limit(dir.resolve("memory.high")));
                if (localCap != Long.MAX_VALUE) {
                    cap = Math.min(cap, localCap);
                    free = Math.min(free, Math.max(0, localCap - limit(dir.resolve("memory.current"))));
                }
            }
            if (Files.exists(dir.resolve("cpu.max"))) {
                String[] quota = Files.readString(dir.resolve("cpu.max")).trim().split("\\s+");
                if (!quota[0].equals("max")) cpuMillis = Math.min(cpuMillis,
                    Long.parseLong(quota[0]) * 1000 / Long.parseLong(quota[1]));
            }
        }
        MemoryUsage heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        long oomKills = -1;
        for (String event : Files.readAllLines(leaf.resolve("memory.events")))
            if (event.startsWith("oom_kill ")) oomKills = Long.parseLong(event.substring(9));
        Path peakFile = leaf.resolve("memory.peak");
        long peak = Files.exists(peakFile) ? limit(peakFile) : -1;
        long[] gc = reclaimed;
        long reuse = Math.max(0, Math.min(heap.getCommitted() - heap.getUsed(),
            gc[0] - Math.max(0, gc[1] - heap.getCommitted()) - heap.getUsed()));
        String json = String.format(Locale.ROOT,
            "{\"generation\":\"%s\",\"timestamp\":%d,\"limit\":%d,\"headroom\":%d,\"current\":%d,"
            + "\"used\":%d,\"committed\":%d,\"heapMax\":%d,\"reusable\":%d,\"cpuMillis\":%d,"
            + "\"oomKills\":%d,\"peak\":%d}%n",
            generation, System.currentTimeMillis(), cap == Long.MAX_VALUE ? 0 : cap,
            free == Long.MAX_VALUE ? 0 : free, current, heap.getUsed(), heap.getCommitted(),
            heap.getMax(), reuse, cpuMillis == Long.MAX_VALUE ? 0 : cpuMillis, oomKills, peak);
        Path temp = file.resolveSibling(file.getFileName() + ".tmp");
        Files.writeString(temp, json);
        Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
}
