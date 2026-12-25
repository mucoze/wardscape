"""A research crew built with CrewAI."""

from crewai import Agent, Crew, Task

researcher = Agent(
    role="Researcher",
    goal="Find facts",
    backstory="Careful.",
    allow_delegation=True,
)
writer = Agent(role="Writer", goal="Write", backstory="Clear.", allow_delegation=False)

crew = Crew(
    agents=[researcher, writer],
    tasks=[Task(description="Write a note", expected_output="A note", agent=writer)],
    memory=True,
)
