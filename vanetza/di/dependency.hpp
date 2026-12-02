#ifndef DEPENDENCY_HPP_K7R2WQ5N
#define DEPENDENCY_HPP_K7R2WQ5N

#include <vanetza/di/factory.hpp>
#include <functional>
#include <memory>
#include <type_traits>
#include <utility>

namespace vanetza
{
namespace di
{

/**
 * Dependency injected into a consumer, either owned by it or borrowed from elsewhere
 */
template<typename T>
class Injected
{
public:
    Injected() = default;
    explicit Injected(std::unique_ptr<T> owned) : m_owned(std::move(owned)), m_object(m_owned.get()) {}
    explicit Injected(T& borrowed) : m_object(&borrowed) {}

    T* get() const noexcept { return m_object; }
    T& operator*() const noexcept { return *m_object; }
    T* operator->() const noexcept { return m_object; }
    explicit operator bool() const noexcept { return m_object != nullptr; }

private:
    std::unique_ptr<T> m_owned;
    T* m_object = nullptr;
};

/**
 * Dependency of a consumer bound to a factory or to an existing instance, unbound if neither
 *
 * Existing instances are bound by std::ref(object) and have to outlive the consumer.
 *
 * \tparam Args arguments passed by the consumer to the factory
 */
template<typename T, typename... Args>
class Dependency
{
    template<typename Create>
    using EnableIfFactory = std::enable_if_t<std::is_constructible<Factory<T, Args...>, Create>::value>;

    template<typename U>
    using EnableIfInstance = std::enable_if_t<std::is_convertible<U*, T*>::value>;

public:
    // unbound, i.e. the dependency is missing
    Dependency() = default;

    // instance created by the factory is owned by the consumer
    template<typename Create, typename = EnableIfFactory<Create>>
    Dependency(Create&& create) : m_factory(std::forward<Create>(create))
    {
    }

    // existing instance is borrowed by the consumer, preferred over the factory for callable instances
    template<typename U, typename = EnableIfInstance<U>>
    Dependency(std::reference_wrapper<U> existing) : m_instance(&existing.get())
    {
    }

    /**
     * Resolve dependency by the consumer
     * \param args arguments passed to the factory
     * \return injected dependency, empty if unbound or creation failed
     */
    Injected<T> resolve(Args... args) const
    {
        return m_instance ? Injected<T> { *m_instance } : Injected<T> { m_factory.create(std::forward<Args>(args)...) };
    }

    // true if bound to a factory or an instance
    explicit operator bool() const noexcept
    {
        return m_instance || m_factory;
    }

private:
    Factory<T, Args...> m_factory;
    T* m_instance = nullptr;
};

} // namespace di
} // namespace vanetza

#endif /* DEPENDENCY_HPP_K7R2WQ5N */
