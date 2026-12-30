import java.io.File;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryUsage;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.stream.Collectors;

import jadx.api.ICodeInfo;
import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.cli.JadxCLI;
import jadx.core.deobf.NameMapper;
import jadx.core.dex.attributes.AFlag;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.core.dex.nodes.PackageNode;
import jadx.core.dex.nodes.ProcessState;
import jadx.core.dex.nodes.RootNode;
import jadx.core.dex.visitors.SaveCode;

/**
 * jadx 를 적은 메모리로 끝까지 돌린다. 옵션과 결과는 jadx 명령줄과 같다.
 *
 * jadx 는 이미 저장한 클래스라도 다른 클래스가 쓰면 다시 올려 두고 끝날 때까지 내려놓지 않는다. 그래서 dex 1MB 에 메모리가 70MB 쯤 들고,
 * 한 번이라도 모자라면 남은 클래스를 모두 버린 채 오류 없이 끝난다. 여기서는 메모리가 차면 저장이 끝난 클래스를 내려놓고(또 쓰이면 jadx 가 다시 읽는다),
 * 그래도 모자라 못 푼 것은 맨 뒤에 하나씩 다시 푼다. 앱 전체를 한 번에 읽으므로 새로 지은 이름이 나눠 풀 때처럼 어긋나지 않는다.
 * 아직 저장하지 않은 클래스는 내려놓지 않는다: 처음부터 두 번 풀면 익명 클래스가 겹쳐 나온다. 그런 것이 쌓이지 않게 저장하는 차례를 바꾼다(order).
 *
 * 하는 동안 <결과 폴더>/jadx.at 에 "<저장한 수> <전체>" 를 적는다.
 * 끝에 "JadxLean <저장한 수> <전체>" 한 줄과, 못 푼 것마다 "JadxLean left <클래스> <까닭>" 을 찍는다.
 * 고친 뒤에는 다시 컴파일해 .class 도 함께 커밋한다 (jadx 가 자바 11 부터 돌므로 그에 맞춘다):
 *   javac --release 11 -encoding UTF-8 -cp <jadx>/lib/jadx-1.5.7-all.jar JadxLean.java
 */
public class JadxLean {
    private static final ReadWriteLock GATE = new ReentrantReadWriteLock();        // 풀 때는 여럿이 함께, 내려놓을 때는 혼자
    private static final Set<ClassNode> SAVED = ConcurrentHashMap.newKeySet();
    private static final Queue<Item> SHORT = new ConcurrentLinkedQueue<>();        // 메모리가 모자라 못 푼 것
    private static final Map<String, String> LEFT = new ConcurrentHashMap<>();
    private static final Map<String, ClassNode> FILES = new ConcurrentHashMap<>(); // 적은 파일(소문자로) → 그 클래스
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
        packages(jadx.getRoot());
        out = x.getOutDirSrc();
        if (!x.isSkipResources()) {
            jadx.saveResources();
        }
        List<JavaClass> all = x.isSkipSources() ? List.of()
                : jadx.getClasses().stream().filter(c -> !c.getClassNode().contains(AFlag.DONT_GENERATE)).collect(Collectors.toList());
        ExecutorService pool = Executors.newFixedThreadPool(x.getThreadsCount());
        for (Item i : order(all)) {
            pool.execute(() -> save(i, false));
        }
        pool.shutdown();
        try {
            while (!pool.awaitTermination(3, TimeUnit.SECONDS)) {
                tell(new File(x.getOutDir(), "jadx.at"), all.size());
            }
        } catch (InterruptedException e) {
            return 1;
        }
        for (Item i : SHORT) {
            free(true);
            save(i, true);
        }
        System.out.printf("%nJadxLean %d %d%n", all.size() - LEFT.size(), all.size());
        LEFT.forEach((name, why) -> System.out.println("JadxLean left " + name + " " + why));
        return 0;
    }

    /**
     * jadx 가 앞에 번호를 붙인 꾸러미 이름(p536kotlin, p054ui)을 본디 이름으로 되돌린다.
     * 되찾은 이름이 본디 있던 꾸러미로 들어가면 이름이 같은 꾸러미가 둘이 되고, jadx 는 파일이 겹칠까 봐 뒤의 것을 바꾼다. 파일은 write 가 겹치지 않게 적는다.
     * 두 글자 이하는 새로 지은 이름과 가릴 수 없어, 부른 쪽이 -Djadxlean.keep 의 파일에 한 줄에 하나씩 적어 준 것만 되돌린다. 자바에서 이름으로 쓸 수 없는 말(new, do)은 그대로 둔다.
     */
    private static void packages(RootNode root) {
        Set<String> keep = new HashSet<>();
        String at = System.getProperty("jadxlean.keep");
        try {
            if (at != null) {
                keep.addAll(Files.readAllLines(Paths.get(at)));
            }
        } catch (IOException e) {                                                  // 이름이 덜 고울 뿐이다
            keep.clear();
        }
        boolean any = false;
        for (PackageNode p : root.getPackages()) {
            String was = p.getPkgInfo().getName();
            String now = p.getAliasPkgInfo().getName();
            int head = now.length() - was.length();
            if (head >= 4 && now.charAt(0) == 'p' && now.endsWith(was) && now.substring(1, head).chars().allMatch(Character::isDigit)
                    && NameMapper.isValidIdentifier(was) && (was.length() > 2 || keep.contains(p.getPkgInfo().getFullName()))) {
                p.setLeafAlias(was, false);
                any = true;
            }
        }
        if (any) {
            root.runPackagesUpdate();
        }
    }

    /** 클래스 하나: 무게(명령 수), 이것이 쓰는 것과 이것을 쓰는 것, 이것을 저장하려면 새로 올려 둬야 하는 무게 */
    private static final class Item {
        final Set<Item> uses = new LinkedHashSet<>();
        final List<Item> users = new ArrayList<>();
        final AtomicInteger left = new AtomicInteger();                            // 이것을 쓰는 클래스 가운데 아직 저장하지 않은 수
        final ClassNode node;
        final int at;
        JavaClass cls;                                                             // 저장하지 않는 것(다른 클래스의 코드에 녹아드는 람다 따위)이면 null
        long weight;
        long need;
        boolean up;

        Item(ClassNode node, int at) {
            this.node = node;
            this.at = at;
            weight = weight(node);
        }

        long cost() {
            return up ? need - weight : need;
        }
    }

    /**
     * 저장하는 차례. 클래스 하나를 저장하려면 그것이 쓰는 클래스를 모두 처리해 올려 두어야 하고, 그것들은 제 차례에 저장할 때까지 내려놓을 수 없다.
     * jadx 의 차례는 쓰는 것이 많은 큰 클래스를 뒤로 미뤄, 클래스가 많은 앱에서는 기다리는 것만으로 힙이 찬다. 새로 올려 둘 것이 가장 적은 클래스부터 저장한다.
     */
    private static List<Item> order(List<JavaClass> all) {
        Map<ClassNode, Item> items = new IdentityHashMap<>();
        for (JavaClass c : all) {
            item(items, c.getClassNode()).cls = c;
        }
        for (JavaClass c : all) {
            Item i = items.get(c.getClassNode());
            c.getClassNode().getDependencies().forEach(d -> i.uses.add(item(items, d.getTopParentClass())));
            c.getClassNode().getCodegenDeps().forEach(d -> i.uses.add(item(items, d.getTopParentClass())));
            i.uses.remove(i);
            for (Item d : i.uses) {
                d.users.add(i);
                d.left.incrementAndGet();
                i.need += d.weight;
            }
        }
        TreeSet<Item> next = new TreeSet<>(Comparator.comparingLong(Item::cost).thenComparingInt(i -> i.at));
        items.values().stream().filter(i -> i.cls != null).forEach(next::add);
        List<Item> list = new ArrayList<>(all.size());
        for (Item i = next.pollFirst(); i != null; i = next.pollFirst()) {
            list.add(i);
            i.uses.forEach(d -> up(next, d));
            up(next, i);
        }
        return list;
    }

    private static Item item(Map<ClassNode, Item> items, ClassNode c) {
        Item i = items.get(c);
        if (i == null) {
            i = new Item(c, items.size());
            items.put(c, i);
        }
        return i;
    }

    /** 방금 저장한 클래스가 쓰던 것: 이것을 쓸 클래스가 더 없으면 바로 내려놓는다. 저장하지 않는 것은 그대로 둔다: 쓰는 쪽이 다시 처리될 때 jadx 가 올려 주지 않는다 */
    private static void used(Item d) {
        if (d.left.decrementAndGet() == 0 && SAVED.contains(d.node)) {
            drop(d.node);
        }
    }

    private static void drop(ClassNode c) {
        synchronized (c.getClassInfo()) {                                          // jadx 도 처리할 때 이것을 잠근다
            if (c.getState() == ProcessState.PROCESS_COMPLETE) {
                c.unload();
                c.setState(ProcessState.GENERATED_AND_UNLOADED);
            }
        }
    }

    private static long weight(ClassNode c) {
        long n = 0;
        for (MethodNode m : c.getMethods()) {
            n += 20 + Math.max(0, m.getInsnsCount());
        }
        for (ClassNode i : c.getInnerClasses()) {
            n += weight(i);
        }
        return n;
    }

    /** 이것은 이제 올라가 있다: 이것을 쓰는 클래스들은 그만큼 새로 올릴 것이 준다 */
    private static void up(TreeSet<Item> next, Item d) {
        if (d.up) {
            return;
        }
        boolean waits = next.remove(d);
        d.up = true;
        if (waits) {
            next.add(d);
        }
        for (Item u : d.users) {
            waits = next.remove(u);
            u.need -= d.weight;
            if (waits) {
                next.add(u);
            }
        }
    }

    private static void tell(File at, int total) {
        try {
            Files.write(at.toPath(), (SAVED.size() + " " + total).getBytes());
        } catch (IOException e) {                                                  // 진행만 못 알릴 뿐이다
            return;
        }
    }

    private static void save(Item i, boolean last) {
        GATE.readLock().lock();
        try {
            write(i.node, i.node.getCode());
            SAVED.add(i.node);
            i.uses.forEach(JadxLean::used);
        } catch (OutOfMemoryError e) {
            if (last) {
                LEFT.put(i.cls.getRawName(), "memory");
            } else {
                SHORT.add(i);
            }
        } catch (Exception e) {                                                    // jadx 가 코드로 옮기지 못한 것
            LEFT.put(i.cls.getRawName(), e.toString().split("\n")[0]);
        } finally {
            GATE.readLock().unlock();
        }
        if (tight()) {
            free(false);
        }
    }

    /**
     * 파일로 적는다. 이름이 대소문자만 다른 클래스(okio 의 Buffer 와 buffer)는 Windows 와 macOS 에서 같은 파일이라 뒤의 것이 앞의 것을 지운다 → 뒤의 것에 번호를 붙인다.
     * jadx 도 이름을 가르지만, 풀면서 toString 을 보고 새로 짓는 이름은 그 뒤에 생긴다.
     */
    private static void write(ClassNode c, ICodeInfo code) {
        if (c.contains(AFlag.DONT_GENERATE) || code.getCodeStr().isEmpty()) {      // 푸는 사이 다른 클래스에 녹아든 것
            return;
        }
        String path = c.getClassInfo().getAliasFullPath();
        String name = path;
        for (int k = 2; FILES.merge(name.toLowerCase(Locale.ROOT), c, (was, me) -> was) != c; k++) {
            name = path + "_" + k;
        }
        if (jadx.getArgs().getSecurity().isValidEntryName(name)) {
            SaveCode.save(code.getCodeStr(), new File(out, name + SaveCode.getFileExtension(c.root())));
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
                if (s == ProcessState.LOADED || s == ProcessState.PROCESS_STARTED) {
                    c.add(AFlag.CLASS_DEEP_RELOAD);                                // 풀다가 메모리가 모자라 멈춘 것은 처음부터
                } else if (SAVED.contains(c)) {
                    drop(c);
                }
            }
            System.gc();
            floor = old == null ? 0 : old.getUsage().getUsed();
        } finally {
            GATE.writeLock().unlock();
        }
    }
}
