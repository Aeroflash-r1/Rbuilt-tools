package dev.rbuild.hilt.lib

import dagger.Module
import dagger.Provides
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@Module
@InstallIn(SingletonComponent::class)
object LibModule {
    @Provides
    fun provideGreeting(): String = "hello from Hilt lib"
}

@EntryPoint
@InstallIn(SingletonComponent::class)
interface LibEntryPoint {
    fun greeting(): String
}
