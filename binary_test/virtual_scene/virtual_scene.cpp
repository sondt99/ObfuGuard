// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// A scene graph: deep inheritance, virtual dispatch through base pointers,
// RTTI, and `dynamic_cast` down the hierarchy. The structure every engine's
// entity/component tree has.
//
// Three things here are hard for an obfuscator and absent from the rest of the
// corpus:
//
//   - A vtable is a table of function POINTERS, written into .rdata by the
//     linker and fixed up by the loader through .reloc. Moving a virtual
//     function's body without updating the slot leaves the slot pointing at
//     whatever the obfuscator wrote over the original -- which is why the only
//     safe answer is a trampoline at the original entry, and why this program
//     calls every virtual through a base pointer the compiler cannot devirtualise.
//   - /OPT:ICF folds identical function bodies, so two unrelated virtuals can
//     share one address and one .pdata entry. Several overrides below are
//     deliberately identical for exactly that reason.
//   - `dynamic_cast` walks RTTI structures full of RVAs. Damage any of the
//     types' layout and it silently returns null instead of crashing, so the
//     failure shows up as wrong output rather than a fault.

#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

namespace {

class Node {
public:
    explicit Node(uint32_t id) : id_(id) {}
    virtual ~Node() = default;

    virtual const char* kind() const { return "node"; }
    virtual uint64_t tick(uint64_t clock) { return clock ^ id_; }
    virtual uint32_t cost() const { return 1; }

    uint32_t id() const { return id_; }

    void add(std::unique_ptr<Node> child) { children_.push_back(std::move(child)); }
    const std::vector<std::unique_ptr<Node>>& children() const { return children_; }

private:
    uint32_t id_;
    std::vector<std::unique_ptr<Node>> children_;
};

class Visual : public Node {
public:
    using Node::Node;
    const char* kind() const override { return "visual"; }
    uint64_t tick(uint64_t clock) override { return clock * 31u + id(); }
    uint32_t cost() const override { return 4; }
    virtual uint32_t draw_calls() const { return 2; }
};

class Mesh : public Visual {
public:
    Mesh(uint32_t id, uint32_t tris) : Visual(id), tris_(tris) {}
    const char* kind() const override { return "mesh"; }
    uint64_t tick(uint64_t clock) override { return clock * 131u + tris_; }
    uint32_t cost() const override { return tris_ / 64u + 1u; }
    uint32_t draw_calls() const override { return 1 + tris_ / 1024u; }
    uint32_t triangles() const { return tris_; }

private:
    uint32_t tris_;
};

class Sprite : public Visual {
public:
    using Visual::Visual;
    const char* kind() const override { return "sprite"; }
    // Identical body to Emitter::cost() below, so /OPT:ICF folds them onto one
    // address: two entries in the vtable, one function, one .pdata entry.
    uint32_t cost() const override { return 7; }
    uint32_t draw_calls() const override { return 1; }
};

class Emitter : public Visual {
public:
    using Visual::Visual;
    const char* kind() const override { return "emitter"; }
    uint32_t cost() const override { return 7; }
    uint32_t draw_calls() const override { return 3; }
};

class Collider : public Node {
public:
    using Node::Node;
    const char* kind() const override { return "collider"; }
    uint64_t tick(uint64_t clock) override { return clock + id() * 7u; }
    uint32_t cost() const override { return 2; }
    virtual bool solid() const { return true; }
};

struct Totals {
    uint64_t clock = 1469598103934665603ull;
    uint32_t cost = 0;
    uint32_t draw_calls = 0;
    uint32_t triangles = 0;
    uint32_t solids = 0;
    uint32_t visuals = 0;
    uint32_t nodes = 0;
};

void walk(Node& node, Totals& t) {
    ++t.nodes;
    t.clock = node.tick(t.clock);
    t.cost += node.cost();

    // Through a base reference, so the call cannot be devirtualised away and
    // the vtable slot is really read at run time.
    if (auto* v = dynamic_cast<Visual*>(&node)) {
        ++t.visuals;
        t.draw_calls += v->draw_calls();
        if (auto* m = dynamic_cast<Mesh*>(v))
            t.triangles += m->triangles();
    } else if (auto* c = dynamic_cast<Collider*>(&node)) {
        if (c->solid())
            ++t.solids;
    }

    for (const std::unique_ptr<Node>& child : node.children())
        walk(*child, t);
}

std::unique_ptr<Node> build(uint32_t depth, uint32_t& next_id, uint32_t fanout) {
    const uint32_t id = next_id++;
    std::unique_ptr<Node> node;
    switch (id % 5u) {
    case 0: node = std::make_unique<Mesh>(id, 64u + id * 37u % 4096u); break;
    case 1: node = std::make_unique<Sprite>(id); break;
    case 2: node = std::make_unique<Emitter>(id); break;
    case 3: node = std::make_unique<Collider>(id); break;
    default: node = std::make_unique<Node>(id); break;
    }
    if (depth > 0)
        for (uint32_t i = 0; i < fanout; ++i)
            node->add(build(depth - 1, next_id, fanout));
    return node;
}

} // namespace

int main() {
    uint32_t next_id = 1;
    std::unique_ptr<Node> root = build(6, next_id, 3);

    Totals t;
    for (int pass = 0; pass < 20; ++pass)
        walk(*root, t);

    std::printf("nodes       %u\n", t.nodes);
    std::printf("visuals     %u\n", t.visuals);
    std::printf("solids      %u\n", t.solids);
    std::printf("cost        %u\n", t.cost);
    std::printf("draw calls  %u\n", t.draw_calls);
    std::printf("triangles   %u\n", t.triangles);
    std::printf("clock       %016llx\n", static_cast<unsigned long long>(t.clock));
    std::printf("root kind   %s\n", root->kind());
    return 0;
}
