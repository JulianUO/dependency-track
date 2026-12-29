@Path("/v1/entries")
class EntryResource {
    @POST public EntryView create(@Valid NewEntry e) { return null; }
    @GET @Path("/{id}") public EntryView get(@PathParam("id") String id) { return null; }
    @GET public List<EntryView> list(@QueryParam("owner") String owner) { return null; }
}
record NewEntry(@NotNull BigDecimal amount, @NotNull String currency) {}
record EntryView(String id, BigDecimal amount) {}
