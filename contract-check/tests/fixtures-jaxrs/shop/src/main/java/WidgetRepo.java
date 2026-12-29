@Stateless
public class WidgetRepo extends BaseRepo {
    private static final String BASE_URL = Props.getRequired("app.stock.url");
    private static final String WIDGETS_URI = "/widgets/";
    private static final String ONE_URI = "/owners/%s/widgets/%s";
    @Override public String getBaseUrl() { return BASE_URL; }
    public Copy get(String id) { return executeGetMethod(SYSTEM, Copy.class, WIDGETS_URI + id); }
    public Copy one(String o, String w) { return executeGetMethod(SYSTEM, Copy.class, String.format(ONE_URI, o, w)); }
    public List<Copy> all() { return executeGetMethod(SYSTEM, new TypeReference<List<Copy>>() {}, WIDGETS_URI); }
    public Copy create(Draft d) { return executePostMethod(SYSTEM, Copy.class, generateEntityWithJson(d), WIDGETS_URI); }
    public void drop(String id) { executeDeleteMethod(SYSTEM, Void.class, WIDGETS_URI + id); }
    public Copy gone() { return executeGetMethod(SYSTEM, Copy.class, "/vanished"); }
    public Copy search(Map<String, String> f) { String q = buildQuery(f); return executeGetMethod(SYSTEM, Copy.class, q); }
}
record Draft(String name) {}
record Copy(String id) {}
