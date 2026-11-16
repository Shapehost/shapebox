import com.agentscloud.apiprobe.ProbeState;
public final class ProbeStateTest {
    private static void check(boolean value) { if (!value) throw new AssertionError(); }
    public static void main(String[] args) {
        ProbeState state = new ProbeState();
        check(state.taps() == 0 && state.swipe().equals("none"));
        state.tap(); check(state.taps() == 1);
        for (int i = 0; i <= ProbeState.MAX_TAPS; i++) state.tap();
        check(state.taps() == ProbeState.MAX_TAPS);
        check(!state.swipe(47, 0) && !state.swipe(50, 51));
        check(!state.swipe(Float.NaN, 0) && !state.swipe(Float.POSITIVE_INFINITY, 0));
        check(state.swipe(-100, 10) && state.swipe().equals("left"));
        check(state.swipe(100, -10) && state.swipe().equals("right"));
        check(new ProbeState().taps() == 0);
        System.out.println("ProbeState bounds and visible transitions PASS");
    }
}
