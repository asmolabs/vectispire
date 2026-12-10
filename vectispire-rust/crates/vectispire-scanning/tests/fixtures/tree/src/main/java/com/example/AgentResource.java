package com.example;

@Path("/api/v1/agent")
public class AgentResource {
    @GET
    @RequiresAgentKey
    public String jobs() { return "ok"; }

    @POST
    public void hello() {}
}
