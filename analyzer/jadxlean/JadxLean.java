import java.io.File;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryUsage;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.stream.Collectors;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.cli.JadxCLI;
import jadx.core.dex.attributes.AFlag;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.ProcessState;
import jadx.core.dex.visitors.SaveCode;

/**
 * jadx 를 적은 메모리로 끝까지 돌린다. 옵션과 결과는 jadx 명령줄과 같다.
 *
 * jadx 는 이미 저장한 클래스라도 다른 클래스가 쓰면 다시 올려 두고 끝날 때까지 내려놓지 않는다. 그래서 dex 1MB 에 메모리가 70MB 쯤 들고,
 * 한 번이라도 모자라면 남은 클래스를 모두 버린 채 오류 없이 끝난다. 여기서는 메모리가 차면 저장이 끝난 클래스를 내려놓고(또 쓰이면 jadx 가 다시 읽는다),
 * 그래도 모자라 못 푼 것은 맨 뒤에 하나씩 다시 푼다. 앱 전체를 한 번에 읽으므로 새로 지은 이름이 나눠 풀 때처럼 어긋나지 않는다.
 * 아직 저장하지 않은 클래스는 내려놓지 않는다: 처음부터 두 번 풀면 익명 클래스가 겹쳐 나온다.
 *
 * 끝에 "JadxLean <저장한 수> <전체>" 한 줄과, 못 푼 것마다 "JadxLean left <클래스> <까닭>" 을 찍는다.
 * 고친 뒤에는 다시 컴파일해 .class 도 함께 커밋한다 (jadx 가 자바 11 부터 돌므로 그에 맞춘다):
 *   javac --release 11 -encoding UTF-8 -cp <jadx>/lib/jadx-1.5.7-all.jar JadxLean.java
 */
public class JadxLean {
    private static final ReadWriteLock GATE = new ReentrantReadWriteLock();        // 풀 때는 여럿이 함께, 내려놓을 때는 혼자
    private static final Set<ClassNode> SAVED = ConcurrentHashMap.newKeySet();
    private static final Queue<JavaClass> SHORT = new ConcurrentLinkedQueue<>();   // 메모리가 모자라 못 푼 것
    private static final Map<String, String> LEFT = new ConcurrentHashMap<>();
    private static JadxDecompiler jadx;
    private static File out;
    private static MemoryPoolMXBean old;
    private static volatile long floor;                                            // 지난번에 내려놓고도 남은 양

    public static void main(String[] args) {
        System.exit(JadxCLI.execute(args, x -> System.exit(run(x))));
    }

    private static int run(JadxArgs x) {
        for (MemoryPoolMXBean p : ManagementFactory.getMemoryPoolMXBeans()) {
            if (p.getName().endsWith("Old Gen") || p.getName().equals("Tenured Gen")) {
                old = p;
            }
        }
        jadx = new JadxDecompiler(x);
        jadx.load();
        out = x.getOutDirSrc();
        if (!x.isSkipResources()) {
            jadx.saveResources();
        }
        List<JavaClass> all = x.isSkipSources() ? List.of()
                : jadx.getClasses().stream().filter(c -> !c.getClassNode().contains(AFlag.DONT_GENERATE)).collect(Collectors.toList());
        ExecutorService pool = Executors.newFixedThreadPool(x.getThreadsCount());
        for (List<JavaClass> part : jadx.getDecompileScheduler().buildBatches(all)) {
            pool.execute(() -> part.forEach(c -> save(c, false)));
        }
        pool.shutdown();
        try {
            pool.awaitTermination(1, TimeUnit.DAYS);
        } catch (InterruptedException e) {
            return 1;
        }
        for (JavaClass c : SHORT) {
            free(true);
            save(c, true);
        }
        System.out.printf("%nJadxLean %d %d%n", all.size() - LEFT.size(), all.size());
        LEFT.forEach((name, why) -> System.out.println("JadxLean left " + name + " " + why));
        return 0;
    }

    private static void save(JavaClass c, boolean last) {
        GATE.readLock().lock();
        try {
            ClassNode n = c.getClassNode();
            SaveCode.save(out, n, n.getCode());
            SAVED.add(n);
        } catch (OutOfMemoryError e) {
            if (last) {
                LEFT.put(c.getRawName(), "memory");
            } else {
                SHORT.add(c);
            }
        } catch (Exception e) {                                                    // jadx 가 코드로 옮기지 못한 것
            LEFT.put(c.getRawName(), e.toString().split("\n")[0]);
        } finally {
            GATE.readLock().unlock();
        }
        if (tight()) {
            free(false);
        }
    }

    /** 오래 남는 것을 두는 자리가 4분의 3 넘게 찼는가. 내려놓아도 얼마 비지 않았으면 남은 자리의 반이 찰 때까지는 다시 하지 않는다. */
    private static boolean tight() {
        if (old == null) {
            return false;
        }
        MemoryUsage u = old.getUsage();
        return u.getUsed() > Math.max(u.getMax() / 4 * 3, (floor + u.getMax()) / 2);
    }

    private static void free(boolean now) {
        GATE.writeLock().lock();
        try {
            if (!now && !tight()) {                                                // 기다리는 사이 다른 쪽이 했다
                return;
            }
            for (JavaClass j : jadx.getClasses()) {
                ClassNode c = j.getClassNode();
                ProcessState s = c.getState();
                if (s == ProcessState.PROCESS_COMPLETE && SAVED.contains(c)) {
                    c.unload();
                    c.setState(ProcessState.GENERATED_AND_UNLOADED);
                } else if (s == ProcessState.LOADED || s == ProcessState.PROCESS_STARTED) {
                    c.add(AFlag.CLASS_DEEP_RELOAD);                                // 풀다가 메모리가 모자라 멈춘 것은 처음부터
                }
            }
            System.gc();
            floor = old == null ? 0 : old.getUsage().getUsed();
        } finally {
            GATE.writeLock().unlock();
        }
    }
}
