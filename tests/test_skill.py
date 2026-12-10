from pathlib import Path

from fast_agent.skills import SkillRegistry


def _load_registry() -> SkillRegistry:
    skills_dir = Path(__file__).resolve().parents[1] / "skills"
    return SkillRegistry.load_directory(skills_dir)


def _get_skill(registry: SkillRegistry, name: str):
    if isinstance(registry, list):
        for skill in registry:
            if getattr(skill, "name", None) == name:
                return skill

    if hasattr(registry, "get"):
        try:
            return registry.get(name)
        except Exception:
            pass

    if hasattr(registry, "skills"):
        skills = registry.skills
        if isinstance(skills, dict):
            return skills.get(name)
        for skill in skills:
            if getattr(skill, "name", None) == name:
                return skill

    if hasattr(registry, "list"):
        for skill in registry.list():
            if getattr(skill, "name", None) == name:
                return skill

    raise AssertionError(f"Skill {name!r} was not discovered in the registry.")


def _skill_text(skill) -> str:
    parts = [
        getattr(skill, "name", ""),
        getattr(skill, "description", ""),
        getattr(skill, "instructions", ""),
        getattr(skill, "content", ""),
        str(skill),
    ]
    return "\n".join(part for part in parts if part)


def test_website_security_assessment_skill_is_discovered():
    registry = _load_registry()
    skill = _get_skill(registry, "website-security-assessment")
    assert skill is not None


def test_website_security_assessment_skill_metadata():
    registry = _load_registry()
    skill = _get_skill(registry, "website-security-assessment")

    assert getattr(skill, "name", None) == "website-security-assessment"
    description = getattr(skill, "description", "")
    assert description
    assert "authorized" in description.lower()
    assert "website security" in description.lower()


def test_website_security_assessment_skill_instructions_reference_tool_and_safety():
    registry = _load_registry()
    skill = _get_skill(registry, "website-security-assessment")
    text = _skill_text(skill).lower()

    assert "assess_website_security" in text
    assert "authorized" in text
    assert "passive" in text
    assert "cannot guarantee" in text or "does not guarantee" in text
    assert "never run active scans" in text or "never perform active scans" in text
