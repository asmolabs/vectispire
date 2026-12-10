package com.example;

// @GetMapping("/commented-out") — blanked before the patterns read it: é😀 two units for the emoji.
/* @PostMapping("/also-commented") */
@RestController
@RequestMapping("/api/orders")
@PreAuthorize("hasRole('USER')")
public class OrderController {

    @GetMapping
    public List<Order> list() { return List.of(); }

    @GetMapping("/{id}")
    public Order one(@PathVariable long id) { return null; }

    @PermitAll
    @PostMapping(value = "/public", consumes = "application/json")
    public void open() {}

    @RequestMapping(path = "/legacy", method = RequestMethod.DELETE)
    public void legacy() {}

    @RequestMapping("/any")
    public void any() {}

    @PutMapping ( "/spaced" )
    public void spaced() {}

    @PatchMapping("/{id}/note") public void note(Principal principal) {}

    // a string holding "// not a comment" and a char '\''
    @GetMapping("/strings") public String s() { return "// not a comment" + '\''; }
}
