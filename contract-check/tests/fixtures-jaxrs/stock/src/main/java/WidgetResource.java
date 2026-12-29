@ApplicationPath("/api")
class StockApplication {}

@Path("/")
class WidgetResource {
    @GET @Path("/widgets/{id}") public Widget get(@PathParam("id") String id) { return null; }
    @GET @Path("/owners/{owner}/widgets/{id}") public Widget one(@PathParam("owner") String o, @PathParam("id") String i) { return null; }
    @GET @Path("/widgets") public List<Widget> all() { return null; }
    @POST @Path("/widgets") public Widget create(@Valid NewWidget w) { return null; }
    @POST @Path("/gadgets/{action}/{id}") public Widget act(@Valid NewWidget w) { return null; }
}

record NewWidget(@NotNull String sku) {}
record Widget(String id) {}
